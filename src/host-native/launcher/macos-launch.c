/* traceCORE 7.5: "Start traceCORE.app" at the root of the universal drive.
 *
 * Opens traceCORE/platform/macos-<arm64|x64>/traceCORE.app for this Mac (Apple Silicon first, also under Rosetta).
 * The drive is found from where this app is, never from the current folder. Nothing is installed or copied, and
 * Gatekeeper is never worked around: if macOS refuses the inner app, the message says so and where to read more.
 *
 * Built twice (arm64 and x86_64) and joined into one universal file by build/universal.py; on the release Mac it is
 * signed and notarized with the rest of the drive (src/host-native/macos-app.sh). Uses only libSystem.
 */
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void tell(const char *msg)
{
    /* osascript is part of macOS; the text is passed as an argument, never through a shell. */
    char script[2048];
    snprintf(script, sizeof script,
             "display alert \"traceCORE\" message \"%s\" as warning buttons {\"OK\"} default button \"OK\"", msg);
    char *argv[] = {"/usr/bin/osascript", "-e", script, NULL};
    pid_t pid;
    if (posix_spawn(&pid, argv[0], NULL, NULL, argv, environ) == 0) { int st; waitpid(pid, &st, 0); }
    fprintf(stderr, "traceCORE: %s\n", msg);
}

static int is_dir(const char *p) { struct stat s; return stat(p, &s) == 0 && S_ISDIR(s.st_mode); }

int main(void)
{
    char exe[PATH_MAX], real[PATH_MAX], app[PATH_MAX], drive[PATH_MAX], inner[PATH_MAX + 64];
    uint32_t n = sizeof exe;
    if (_NSGetExecutablePath(exe, &n) != 0 || realpath(exe, real) == NULL) { tell("Could not find where this app is."); return 2; }
    /* real = <drive>/Start traceCORE.app/Contents/MacOS/<name> */
    strlcpy(app, real, sizeof app);
    for (int i = 0; i < 3; i++) strlcpy(app, dirname(app), sizeof app);
    strlcpy(drive, dirname(app), sizeof drive);

    int arm = 0; size_t sz = sizeof arm;
    if (sysctlbyname("hw.optional.arm64", &arm, &sz, NULL, 0) != 0) arm = 0;
    const char *first = arm ? "macos-arm64" : "macos-x64";
    snprintf(inner, sizeof inner, "%s/traceCORE/platform/%s/traceCORE.app", drive, first);
    if (!is_dir(inner)) {
        if (arm) {
            snprintf(inner, sizeof inner, "%s/traceCORE/platform/macos-x64/traceCORE.app", drive);
            if (!is_dir(inner)) { tell("This drive has no traceCORE program for this Mac. Copy the universal or macOS package to it again."); return 2; }
        } else { tell("This drive has no traceCORE program for Intel Macs. Copy the universal or macOS package to it again."); return 2; }
    }

    char *argv[] = {"/usr/bin/open", "-n", "-a", inner, NULL};
    pid_t pid;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    if (rc != 0) { tell(strerror(rc)); return 3; }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        tell("macOS did not open traceCORE. If it says the app cannot be checked or is damaged, this copy is not signed: "
             "see READ-ME.txt (On a Mac). traceCORE never turns off Gatekeeper.");
        return 3;
    }
    return 0;
}
