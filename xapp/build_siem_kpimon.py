#!/usr/bin/env python3
"""Build xapp_siem_kpimon OUTSIDE the FlexRIC source tree (no FlexRIC or JamGuard file is changed).
Compiler flags and link line are taken from FlexRIC's own stock example xapp_kpm_moni, so the structs match
the installed FlexRIC build (same KPM version macros, same e42_xapp library).
usage: python3 build_siem_kpimon.py <xapp_siem_kpimon.c> <output binary> [<flexric dir>] [<monitor build dir>]
On failure the compiler output is printed and saved next to the output binary (build_error.txt)."""
import os, re, shlex, subprocess, sys
src = os.path.abspath(os.path.expanduser(sys.argv[1]))
outb = os.path.abspath(os.path.expanduser(sys.argv[2]))
fx = os.path.expanduser(sys.argv[3] if len(sys.argv) > 3 else "~/flexric")
mon = os.path.expanduser(sys.argv[4] if len(sys.argv) > 4 else fx + "/build/examples/xApp/c/monitor")
d = os.path.join(mon, "CMakeFiles", "xapp_kpm_moni.dir")
flags = open(os.path.join(d, "flags.make")).read()
get = lambda k: (re.search(r"^%s = (.*)$" % k, flags, re.M) or [None, ""])[1].strip()
cdefs, cincs, cflags = get("C_DEFINES"), get("C_INCLUDES"), get("C_FLAGS")
cdefs = re.sub(r'-DKPM_MEAS_LIST=\S+', '', cdefs)          # only used by the stock monitor's unit table
obj = outb + ".o"
os.makedirs(os.path.dirname(outb), exist_ok=True)
cc = "cc %s %s %s -I%s -c %s -o %s" % (cflags, cdefs, cincs, shlex.quote(fx), shlex.quote(src), shlex.quote(obj))
link = open(os.path.join(d, "link.txt")).read().split("\n")[0].strip()
t = shlex.split(link)
t = [x for x in t if not x.endswith(".o")]                    # drop the stock example's objects
i = t.index("-o"); t[i + 1] = outb; t.insert(i, obj)          # our object, our output
ln = " ".join(shlex.quote(x) for x in t)
log = []
for step, cmd in (("compile", cc), ("link", ln)):
    r = subprocess.run(cmd, shell=True, cwd=mon, capture_output=True, text=True)
    log.append("$ %s\n%s%s" % (cmd, r.stdout, r.stderr))
    if r.returncode != 0:
        open(os.path.join(os.path.dirname(outb), "build_error.txt"), "w").write("\n".join(log))
        print("\n".join(log)[-4000:]); sys.exit("BUILD FAILED at %s (log: build_error.txt)" % step)
print("BUILD OK:", outb)
