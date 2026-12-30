// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of fchmod_extended (syscall 283, kernel/bsd_fs.cpp), which macOS daemons call
// to change a descriptor's owner, mode and ACL in one go. The guest's owner and mode are
// kept in the host's user.idroid.* extended attributes, so an id of -1 has to leave what the
// file already has rather than record 0xffffffff as its owner, and a mode of -1 has to leave
// the mode alone. As fchown()'s and setattrlist's, only the superuser may move an owner, and
// the owner may set the group to one of its own; an all-(-1) call changes nothing and is
// allowed for anyone holding the descriptor.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "../../kernel/darwin.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/gen/trap_names.inc"
#include "../../kernel/trap.h"

namespace idroid {
uint32_t g_log_mask = 0;
char g_exe_path[1024];
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
}  // namespace idroid

// bsd_fs.cpp's dispatcher, and the guest memory its path arguments point at (this test's own).
namespace idroid::trap {
bool fs_call(Ctx& c, int n, const uint64_t* a, Sys* out);
bool copy_in(void* dst, uint64_t src, size_t n) {
  memcpy(dst, reinterpret_cast<const void*>(src), n);
  return true;
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  memcpy(reinterpret_cast<void*>(dst), src, n);
  return true;
}
}  // namespace idroid::trap

using namespace idroid;
using namespace idroid::trap;
using namespace idroid::gen;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

// What the guest's own stat() would report for the descriptor.
static bool guest_state(int fd, uint32_t* mode, uint32_t* uid, uint32_t* gid) {
  struct stat st;
  if (fstat(fd, &st) != 0) return false;
  darwin::apply_guest_mode(st, nullptr, fd);
  *mode = st.st_mode & 07777;
  *uid = st.st_uid;
  *gid = st.st_gid;
  return true;
}

int main() {
  shm::init();
  proc::init_first(getpid());  // the caller's credentials, as root

  const char* dir = getenv("TMPDIR");
  if (!dir || !*dir) dir = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";

  char path[512];
  snprintf(path, sizeof path, "%s/fchmodext-XXXXXX", dir);
  int fd = mkstemp(path);
  if (fd < 0) fatal("mkstemp %s: %s", path, strerror(errno));
  int closed = open(path, O_RDONLY);
  if (closed < 0) fatal("open %s: %s", path, strerror(errno));
  close(closed);  // a descriptor that is really closed

  uint32_t mode = 0, uid = 0, gid = 0;
  guest_state(fd, &mode, &uid, &gid);
  const uint32_t owner_uid = uid, owner_gid = gid;

  check(fchmod_extended(fd, 0xffffffffu, 0xffffffffu, 0444) == 0, "a read-only mode is set");
  check(guest_state(fd, &mode, &uid, &gid) && mode == 0444, "the guest sees mode 0444");

  check(fchmod_extended(fd, 501, 0xffffffffu, -1) == 0, "a uid alone is changed");
  check(guest_state(fd, &mode, &uid, &gid) && uid == 501 && gid == owner_gid && mode == 0444,
        "the guest sees the new uid with the gid and the mode kept");

  check(fchmod_extended(fd, 0xffffffffu, 502, -1) == 0, "a gid alone is changed");
  check(guest_state(fd, &mode, &uid, &gid) && uid == 501 && gid == 502 && mode == 0444,
        "the guest sees the new gid with the uid and the mode kept");

  check(fchmod_extended(fd, 0xffffffffu, 0xffffffffu, 0644) == 0, "a group-readable mode is set");
  check(guest_state(fd, &mode, &uid, &gid) && mode == 0644 && uid == 501 && gid == 502,
        "the guest sees mode 0644 with the owner kept");

  check(fchmod_extended(fd, 0xffffffffu, 0xffffffffu, -1) == 0, "nothing to change succeeds");
  check(guest_state(fd, &mode, &uid, &gid) && mode == 0644 && uid == 501 && gid == 502,
        "an all-(-1) call leaves the file as it was");

  // libSystem's acl_set_fd: "no id" is KAUTH_UID_NONE, and only the ACL is given.
  uint8_t acl[darwin::kFilesecHeader + darwin::kAclEntrySize] = {}, got[darwin::kAclMaxSize];
  const uint32_t magic = darwin::kFilesecMagic, entries = 1;
  memcpy(acl, &magic, 4);
  memcpy(acl + 36, &entries, 4);
  uint32_t uid0 = 0, gid0 = 0, mode0 = 0;
  guest_state(fd, &mode0, &uid0, &gid0);
  check(fchmod_extended(fd, proc::kAuthIdNone, proc::kAuthIdNone, -1, acl, sizeof acl) == 0 &&
            darwin::get_guest_acl(nullptr, fd, true, got, sizeof got) == static_cast<ssize_t>(sizeof acl) &&
            !memcmp(got, acl, sizeof acl),
        "an ACL is kept");
  guest_state(fd, &mode, &uid, &gid);
  check(uid == uid0 && gid == gid0 && mode == mode0, "and the owner, the group and the mode stay");
  check(fchmod_extended(fd, proc::kAuthIdNone, proc::kAuthIdNone, -1, acl, 0) == 0 &&
            darwin::get_guest_acl(nullptr, fd, true, got, sizeof got) == 0,
        "an ACL is removed");
  // On an attached read-only volume nothing changes, the ACL before the mode neither.
  darwin::g_read_only_folders = [] { return true; };
  darwin::g_on_attached_volume = [](const char*) { return true; };
  check(fchmod_extended(fd, 601, 602, 0600, acl, sizeof acl) == EROFS, "a read-only volume's file is EROFS");
  check(fchmod_extended(fd, proc::kAuthIdNone, proc::kAuthIdNone, -1, acl, sizeof acl) == EROFS,
        "and so is its ACL alone");
  check(fchmod_extended(fd, proc::kAuthIdNone, proc::kAuthIdNone, -1) == 0, "no change is no error there");
  darwin::g_read_only_folders = nullptr;
  darwin::g_on_attached_volume = nullptr;
  guest_state(fd, &mode, &uid, &gid);
  check(uid == uid0 && gid == gid0 && mode == mode0 &&
            darwin::get_guest_acl(nullptr, fd, true, got, sizeof got) == 0,
        "the read-only volume's file is as it was");
  check(fchmod_extended(fd, 601, 602, 0600) == 0, "a new owner and mode together");
  check(guest_state(fd, &mode, &uid, &gid) && mode == 0600 && uid == 601 && gid == 602,
        "the guest sees both of them");

  check(fchmod_extended(-1, 0xffffffffu, 0xffffffffu, 0644) == EBADF, "a bad descriptor is EBADF");
  check(fchmod_extended(closed, 501, 502, 0644) == EBADF, "a closed descriptor is EBADF");

  // A second file, so an ordinary caller has one of its own to change the group of.
  char other[512];
  snprintf(other, sizeof other, "%s/fchmodext-XXXXXX", dir);
  int other_fd = mkstemp(other);
  if (other_fd < 0) fatal("mkstemp %s: %s", other, strerror(errno));
  check(fchmod_extended(other_fd, 4321, 502, -1) == 0, "root hands the second file to uid 4321");
  check(guest_state(other_fd, &mode, &uid, &gid) && uid == 4321 && gid == 502,
        "the guest sees the second file under uid 4321 with gid 502");

  // As fchown()'s and setattrlist's, a non-root caller may not move an owner, and may only
  // move the group of a file it owns (proc::assume_identity, as setuid() does).
  check(proc::assume_identity(4321, 4321) == 0, "the caller assumes an ordinary identity");
  check(fchmod_extended(fd, 0xffffffffu, 0xffffffffu, -1) == 0,
        "an all-(-1) call is allowed for anyone with the descriptor");
  check(fchmod_extended(fd, 501, 502, 0600) == EPERM, "moving the owner to a third party is EPERM");
  check(fchmod_extended(fd, proc::kAuthIdNone, proc::kAuthIdNone, -1) == 0, "no id is no change for anyone");
  check(fchmod_extended(fd, 4321, 0xffffffffu, -1) == EPERM,
        "taking over another user's file is EPERM");
  check(fchmod_extended(fd, 0xffffffffu, 4321, -1) == EPERM,
        "changing another user's file's group is EPERM");
  check(guest_state(fd, &mode, &uid, &gid) && uid == 601 && gid == 602 && mode == 0600,
        "a refused change leaves the owner, the group and the mode as they were");
  check(fchmod_extended(other_fd, 0xffffffffu, 4321, -1) == 0, "an owner may set its own group");
  check(guest_state(other_fd, &mode, &uid, &gid) && uid == 4321 && gid == 4321,
        "the guest sees the second file under uid 4321 with gid 4321");

  // An O_PATH descriptor (O_EVTONLY's), on which Linux takes no extended attribute calls: the
  // recorded owner counts there too, and a recorded mode is replaced.
  check(fchmod_extended(other_fd, 0xffffffffu, 0xffffffffu, 0444) == 0, "an owner may set the mode");
  const int event_fd = open(other, O_PATH | O_CLOEXEC);
  check(fchmod_extended(event_fd, proc::kAuthIdNone, proc::kAuthIdNone, 0640, acl, sizeof acl) == 0 &&
            darwin::get_guest_acl(nullptr, other_fd, true, got, sizeof got) == static_cast<ssize_t>(sizeof acl),
        "an owner may give an ACL and a mode through an O_PATH descriptor");
  check(guest_state(other_fd, &mode, &uid, &gid) && uid == 4321 && mode == 0640,
        "the guest sees mode 0640 with the owner kept");
  close(event_fd);

  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0, "the caller returns to root");
  check(fchmod_extended(fd, 501, 502, 0600) == 0, "root may move the owner again");

  // Back to the file's own owner, so the next run starts from the same state.
  check(fchmod_extended(fd, owner_uid, owner_gid, 0600) == 0, "the owner returns to the caller's");

  close(other_fd);
  unlink(other);
  close(fd);
  unlink(path);

  // The mode is the owner's, through the dispatcher as through the call: a caller that is not
  // the file's recorded owner is refused, and the owner itself is not.
  {
    char owned[512];
    snprintf(owned, sizeof owned, "%s/owner-check", dir);
    const int f = open(owned, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (f < 0) fatal("open %s: %s", owned, strerror(errno));
    path::set_root(dir);
    Ctx c{nullptr, nullptr};
    Sys out;
    const char* guest = "/owner-check";
    uint64_t by_name[2] = {reinterpret_cast<uint64_t>(const_cast<char*>(guest)), 0600};
    uint64_t by_fd[2] = {static_cast<uint64_t>(f), 0640};
    check(darwin::set_owner(nullptr, f, 502, 20) == 0, "the file is recorded as 502's");
    check(proc::assume_identity(501, 20) == 0, "the caller is 501");
    check(fs_call(c, B_chmod, by_name, &out) && out.err == darwin::EPERM_,
          "chmod on another user's file is EPERM");
    check(fs_call(c, B_fchmod, by_fd, &out) && out.err == darwin::EPERM_,
          "fchmod on another user's file is EPERM");
    check(darwin::set_owner(nullptr, f, 501, 20) == 0, "the file is recorded as the caller's");
    check(fs_call(c, B_chmod, by_name, &out) && out.err == 0,
          "chmod on the caller's own file changes its mode");
    check(fs_call(c, B_fchmod, by_fd, &out) && out.err == 0,
          "fchmod on the caller's own file changes its mode");
    check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0, "the caller returns to root");
    close(f);
    unlink(owned);
    path::set_root("/");
  }

  // A full descriptor table must not take a mode change away: chmod authorizes and changes the
  // name it resolved, and fchmod the descriptor it was given, each without a descriptor of its
  // own to hold.
  {
    char chmod_path[512], fchmod_path[512];
    snprintf(chmod_path, sizeof chmod_path, "%s/full-table-chmod", dir);
    snprintf(fchmod_path, sizeof fchmod_path, "%s/full-table-fchmod", dir);
    int cfd = open(chmod_path, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    int ffd = open(fchmod_path, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    if (cfd < 0 || ffd < 0) fatal("open under %s: %s", dir, strerror(errno));
    close(cfd);
    path::set_root(dir);

    struct rlimit old_limit{};
    if (getrlimit(RLIMIT_NOFILE, &old_limit) != 0) fatal("getrlimit: %s", strerror(errno));
    struct rlimit low = old_limit;
    if (low.rlim_cur > 64) low.rlim_cur = 64;
    check(setrlimit(RLIMIT_NOFILE, &low) == 0, "a descriptor table of 64 entries");
    std::vector<int> full;
    for (;;) {
      const int f = open("/dev/null", O_RDONLY);
      if (f < 0) break;
      full.push_back(f);
    }
    check(errno == EMFILE, "every descriptor is taken");

    Ctx c{nullptr, nullptr};
    Sys out;
    const char* guest = "/full-table-chmod";
    uint64_t chmod_args[2] = {reinterpret_cast<uint64_t>(const_cast<char*>(guest)), 0444};
    check(fs_call(c, B_chmod, chmod_args, &out) && out.err == 0,
          "chmod by name changes a mode with a full table");
    uint64_t fchmod_args[2] = {static_cast<uint64_t>(ffd), 0400};
    check(fs_call(c, B_fchmod, fchmod_args, &out) && out.err == 0,
          "fchmod changes a mode with a full table");

    for (int f : full) close(f);
    check(setrlimit(RLIMIT_NOFILE, &old_limit) == 0, "the descriptor table is back");
    uint32_t m = 0, u = 0, g = 0;
    check(guest_state(ffd, &m, &u, &g) && m == 0400, "the guest sees the mode fchmod set");
    close(ffd);
    const int back = open(chmod_path, O_RDONLY);
    check(back >= 0 && guest_state(back, &m, &u, &g) && m == 0444,
          "the guest sees the mode chmod set");
    if (back >= 0) close(back);
    unlink(chmod_path);
    unlink(fchmod_path);
    path::set_root("/");
  }
  if (failures) {
    printf("%d checks failed\n", failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
