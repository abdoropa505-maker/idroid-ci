// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of chmod and fchmod at the calls' own entry (kernel/bsd_fs.cpp): the mode is the
// file's owner's or the superuser's, and a full descriptor table does not take the call away.
// The guest's owner is the one apply_guest_mode reports, so it is recorded here the way the
// kernel records it.
//   scripts/test-host.sh
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../../kernel/darwin.h"
#include "../../kernel/path.h"
#include "../../kernel/proc.h"
#include "syscalls.h"

// The mode the guest sees for a file.
static uint32_t guest_mode(const char* host) {
  struct stat st {};
  if (stat(host, &st) != 0) return 0xffffffffu;
  darwin::apply_guest_mode(st, host, -1);
  return static_cast<uint32_t>(st.st_mode & 07777);
}

// Binds a local socket at a guest path, the way the guest does: Darwin's address layout is a
// length, the family as 1, then the path.
static bool bind_socket_in(uint64_t* fd_out, const char* guest_path) {
  const uint64_t addr = guest_pages(4096);
  char* raw = reinterpret_cast<char*>(addr);
  const size_t n = strlen(guest_path) + 1;
  raw[0] = static_cast<char>(2 + n);
  raw[1] = 1;  // AF_UNIX as Darwin spells it
  memcpy(raw + 2, guest_path, n);
  const long long s = result(call(B_socket, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0));
  if (s < 0) {
    printf("FAIL a socket: %lld\n", s);
    return false;
  }
  *fd_out = static_cast<uint64_t>(s);
  const long long r = result(call(B_bind, *fd_out, addr, 2 + n));
  if (r != 0) {
    printf("FAIL bind %s: %lld\n", guest_path, r);
    close(static_cast<int>(*fd_out));
    return false;
  }
  return true;
}

int main() {
  start("chmodauth");

  char owned[path::kMax], table[path::kMax];
  snprintf(owned, sizeof owned, "%s/owned", path::root());
  snprintf(table, sizeof table, "%s/table", path::root());
  // The table the kernel allocates in init_ino_cache(), here as the kernel does it.
  darwin::init_creator_table();
  const int owned_fd = open(owned, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
  const int table_fd = open(table, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
  if (owned_fd < 0 || table_fd < 0) {
    printf("FAIL a file to change the mode of\n");
    return 1;
  }
  const uint64_t owned_name = guest_pages(4096);
  put_text(owned_name, "/owned");
  const uint64_t table_name = guest_pages(4096);
  put_text(table_name, "/table");

  // The mode is the owner's: another user's file is refused, the caller's own is changed.
  if (darwin::set_owner(nullptr, owned_fd, 502, 20) != 0) {
    printf("FAIL the file is recorded as 502's\n");
    return 1;
  }
  if (proc::assume_identity(501, 20) != 0) {
    printf("FAIL the caller is 501\n");
    return 1;
  }
  expect("chmod on another user's file", result(call(B_chmod, owned_name, 0600)), -darwin::EPERM_);
  expect("fchmod on another user's file", result(call(B_fchmod, uint64_t(owned_fd), 0640)),
         -darwin::EPERM_);
  if (darwin::set_owner(nullptr, owned_fd, 501, 20) != 0) {
    printf("FAIL the file is recorded as the caller's\n");
    return 1;
  }
  expect("chmod on the caller's own file", result(call(B_chmod, owned_name, 0600)), 0);
  expect("the mode chmod set", guest_mode(owned), 0600);
  expect("fchmod on the caller's own file", result(call(B_fchmod, uint64_t(owned_fd), 0640)), 0);
  expect("the mode fchmod set", guest_mode(owned), 0640);
  // A no-follow call still reads the owner the file itself records: the held file is read
  // through its own descriptor, not through the link that names it.
  const uint64_t at_fdcwd = static_cast<uint64_t>(static_cast<int64_t>(darwin::AT_FDCWD_));
  expect("chmod with AT_SYMLINK_NOFOLLOW on the caller's own file",
         result(call(B_fchmodat, at_fdcwd, owned_name, 0640,
                     uint64_t(darwin::AT_SYMLINK_NOFOLLOW_))), 0);
  expect("the mode that no-follow call set", guest_mode(owned), 0640);
  expect("chmod with AT_SYMLINK_NOFOLLOW_ANY on the caller's own file",
         result(call(B_fchmodat, at_fdcwd, owned_name, 0600,
                     uint64_t(darwin::AT_SYMLINK_NOFOLLOW_ANY_))), 0);
  expect("the mode that no-follow-any call set", guest_mode(owned), 0600);
  expect("the caller returns to root",
         proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone), 0);

  // A full descriptor table must not take either call away: chmod authorizes and changes the
  // name it resolved, and fchmod the descriptor it was given.
  struct rlimit old {};
  if (getrlimit(RLIMIT_NOFILE, &old) != 0) {
    printf("FAIL getrlimit\n");
    return 1;
  }
  struct rlimit low = old;
  if (low.rlim_cur > 64) low.rlim_cur = 64;
  expect("a descriptor table of 64 entries", setrlimit(RLIMIT_NOFILE, &low), 0);
  std::vector<int> full;
  for (;;) {
    const int fd = open("/dev/null", O_RDONLY);
    if (fd < 0) break;
    full.push_back(fd);
  }
  expect("every descriptor is taken", errno, EMFILE);
  expect("chmod with a full table", result(call(B_chmod, table_name, 0444)), 0);
  expect("fchmod with a full table", result(call(B_fchmod, uint64_t(table_fd), 0400)), 0);
  for (int fd : full) close(fd);
  expect("the table is back", setrlimit(RLIMIT_NOFILE, &old), 0);
  expect("the mode chmod set with a full table", guest_mode(table), 0400);

  // A socket and a FIFO carry no owner on Linux, so the kernel records the guest that made the
  // node. That guest may set its own node's mode even in a directory another guest owns, and a
  // third guest is still refused. The Clock bridges bind exactly there and close the server when
  // the mode cannot be set.
  char clock[path::kMax];
  snprintf(clock, sizeof clock, "%s/clock", path::root());
  if (mkdir(clock, 0755) != 0) {
    printf("FAIL the shared directory\n");
    return 1;
  }
  const int clock_fd = open(clock, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (clock_fd < 0) {
    printf("FAIL the shared directory's descriptor\n");
    return 1;
  }
  if (darwin::set_owner(clock, clock_fd, 502, 20) != 0) {
    printf("FAIL the shared directory is 502's\n");
    return 1;
  }
  expect("the caller is 501", proc::assume_identity(501, 20), 0);
  uint64_t sock = 0;
  if (!bind_socket_in(&sock, "/clock/clock.sock")) return 1;
  const uint64_t sock_name = guest_pages(4096);
  put_text(sock_name, "/clock/clock.sock");
  expect("chmod on the socket the caller bound", result(call(B_chmod, sock_name, 0666)), 0);
  char sock_host[path::kMax];
  snprintf(sock_host, sizeof sock_host, "%s/clock/clock.sock", path::root());
  expect("the mode the creator set on its socket", guest_mode(sock_host), 0666);
  expect("the caller returns to root",
         proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone), 0);
  expect("the caller is 503", proc::assume_identity(503, 20), 0);
  expect("chmod on another guest's socket", result(call(B_chmod, sock_name, 0600)),
         -darwin::EPERM_);
  // A socket another process binds is the same record here: the table is in the shared arena,
  // not in one process's memory. Without that, the parent reads the directory's owner and
  // refuses its own creator.
  const pid_t child = fork();
  if (child == 0) {
    uint64_t child_fd = 0;
    _exit(bind_socket_in(&child_fd, "/clock/from-child.sock") ? 0 : 1);
  }
  int child_status = 0;
  const bool waited = child > 0 && waitpid(child, &child_status, 0) == child;
  expect("a child process bound a socket", waited && WIFEXITED(child_status) &&
                                             WEXITSTATUS(child_status) == 0, 1);
  const uint64_t child_name = guest_pages(4096);
  put_text(child_name, "/clock/from-child.sock");
  expect("chmod on a socket another process bound", result(call(B_chmod, child_name, 0640)), 0);
  expect("the caller returns to root",
         proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone), 0);
  close(static_cast<int>(sock));
  close(clock_fd);

  // The records' lock comes back from a holder that died: the child takes it and is killed, and
  // the parent's next record must not wait for it forever. A dead holder used to leave every
  // other process spinning, so the deadline turns that into a recorded failure.
  if (darwin::g_creator_lock_hold) {
    const pid_t holder = fork();
    if (holder == 0) {
      darwin::g_creator_lock_hold();
      for (;;) pause();  // the parent kills this process while it holds the lock
    }
    usleep(200000);
    if (holder > 0) {
      kill(holder, SIGKILL);
      int held_status = 0;
      waitpid(holder, &held_status, 0);
    }
    signal(SIGALRM, [](int) {
      // stderr, flushed: _exit() does not flush stdout, and the line is the whole point of the
      // deadline when the lock never comes back.
      fprintf(stderr, "FAIL the records' lock was not recovered from a dead holder\n");
      fflush(stderr);
      _exit(1);
    });
    alarm(5);
    darwin::g_note_creator(7, 8, S_IFSOCK, 501, 20);
    alarm(0);
    expect("the records' lock came back from a dead holder", 1, 1);
  }

  close(owned_fd);
  close(table_fd);
  return finish();
}
