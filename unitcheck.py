#!/usr/bin/env python3
"""lumio-unitcheck: static linter and hardening scorer for systemd unit files.

Zero dependencies (Python 3.9+ stdlib). Works on any OS, in CI, on unit files that are not
installed: no systemd, no running unit. Reports correctness problems (typos, wrong
section, deprecated directives, bad ExecStart) and a 0-100 hardening score with the exact
directives to add.
"""
import argparse
import difflib
import json
import os
import re
import sys

VERSION = "1.1.0"
SEV_ORDER = {"info": 0, "warn": 1, "error": 2}

KNOWN = {
    "Unit": """Description Documentation Wants Requires Requisite BindsTo PartOf Upholds Conflicts Before After
        OnFailure OnSuccess PropagatesStopTo StopPropagatedFrom JoinsNamespaceOf RequiresMountsFor
        OnFailureJobMode IgnoreOnIsolate StopWhenUnneeded RefuseManualStart RefuseManualStop
        AllowIsolate DefaultDependencies SurviveFinalKillSignal JobTimeoutSec JobRunningTimeoutSec
        JobTimeoutAction StartLimitIntervalSec StartLimitBurst StartLimitAction FailureAction
        SuccessAction RebootArgument ConditionPathExists ConditionPathExistsGlob ConditionPathIsDirectory
        ConditionFileNotEmpty ConditionFileIsExecutable ConditionUser ConditionGroup ConditionHost
        ConditionKernelCommandLine ConditionVirtualization ConditionArchitecture ConditionFirstBoot
        ConditionNeedsUpdate ConditionACPower ConditionSecurity ConditionCapability ConditionControlGroupController
        ConditionDirectoryNotEmpty ConditionPathIsMountPoint ConditionPathIsReadWrite ConditionPathIsSymbolicLink
        ConditionCPUs ConditionMemory ConditionEnvironment ConditionOSRelease ConditionKernelVersion
        AssertPathExists AssertFileNotEmpty AssertFileIsExecutable AssertUser AssertGroup AssertVirtualization
        AssertArchitecture AssertSecurity AssertDirectoryNotEmpty AssertPathIsDirectory""".split(),
    "Service": """Type ExitType RemainAfterExit GuessMainPID PIDFile BusName ExecStart ExecStartPre ExecStartPost
        ExecCondition ExecReload ExecStop ExecStopPost RestartSec RestartSteps RestartMaxDelaySec TimeoutStartSec
        TimeoutStopSec TimeoutAbortSec TimeoutSec TimeoutStartFailureMode TimeoutStopFailureMode RuntimeMaxSec
        RuntimeRandomizedExtraSec WatchdogSec Restart RestartMode SuccessExitStatus RestartPreventExitStatus
        RestartForceExitStatus RootDirectoryStartOnly NonBlocking NotifyAccess Sockets FileDescriptorStoreMax
        FileDescriptorStorePreserve USBFunctionDescriptors USBFunctionStrings OOMPolicy OpenFile ReloadSignal
        User Group DynamicUser SupplementaryGroups PAMName WorkingDirectory RootDirectory RootImage RootImageOptions
        RootHash RootVerity RootEphemeral MountAPIVFS BindPaths BindReadOnlyPaths ExtensionImages MountImages
        ExtensionDirectories Environment EnvironmentFile PassEnvironment UnsetEnvironment StandardInput
        StandardOutput StandardError StandardInputText StandardInputData TTYPath TTYReset TTYVHangup TTYVTDisallocate
        SyslogIdentifier SyslogFacility SyslogLevel SyslogLevelPrefix LogLevelMax LogExtraFields LogRateLimitIntervalSec
        LogRateLimitBurst LogFilterPatterns LogNamespace LimitCPU LimitFSIZE LimitDATA LimitSTACK LimitCORE LimitRSS
        LimitNOFILE LimitAS LimitNPROC LimitMEMLOCK LimitLOCKS LimitSIGPENDING LimitMSGQUEUE LimitNICE LimitRTPRIO
        LimitRTTIME UMask CoredumpFilter Nice OOMScoreAdjust IOSchedulingClass IOSchedulingPriority CPUSchedulingPolicy
        CPUSchedulingPriority CPUSchedulingResetOnFork CPUAffinity NUMAPolicy NUMAMask TimerSlackNSec
        ProtectSystem ProtectHome PrivateTmp PrivateDevices PrivateNetwork PrivateUsers PrivateMounts PrivateIPC
        ProtectKernelTunables ProtectKernelModules ProtectKernelLogs ProtectControlGroups ProtectClock ProtectHostname
        ProtectProc ProcSubset NoNewPrivileges RestrictAddressFamilies RestrictNamespaces RestrictRealtime
        RestrictSUIDSGID RestrictFileSystems LockPersonality MemoryDenyWriteExecute SystemCallFilter SystemCallLog
        SystemCallArchitectures SystemCallErrorNumber CapabilityBoundingSet AmbientCapabilities SecureBits
        ReadWritePaths ReadOnlyPaths InaccessiblePaths ExecPaths NoExecPaths TemporaryFileSystem
        RuntimeDirectory RuntimeDirectoryMode RuntimeDirectoryPreserve StateDirectory StateDirectoryMode
        CacheDirectory CacheDirectoryMode LogsDirectory LogsDirectoryMode ConfigurationDirectory
        ConfigurationDirectoryMode SELinuxContext AppArmorProfile SmackProcessLabel IPAddressAllow IPAddressDeny
        IPAccounting IPIngressFilterPath IPEgressFilterPath SocketBindAllow SocketBindDeny NetworkNamespacePath
        CPUAccounting MemoryAccounting IOAccounting TasksAccounting CPUWeight StartupCPUWeight CPUQuota
        CPUQuotaPeriodSec AllowedCPUs MemoryMin MemoryLow MemoryHigh MemoryMax MemorySwapMax MemoryZSwapMax
        TasksMax IOWeight StartupIOWeight IODeviceWeight IOReadBandwidthMax IOWriteBandwidthMax DeviceAllow
        DevicePolicy Slice Delegate DisableControllers ManagedOOMSwap ManagedOOMMemoryPressure
        ManagedOOMMemoryPressureLimit ManagedOOMPreference KillMode KillSignal RestartKillSignal FinalKillSignal
        SendSIGKILL SendSIGHUP WatchdogSignal CollectMode""".split(),
    "Install": "Alias WantedBy RequiredBy UpheldBy Also DefaultInstance".split(),
    "Socket": """ListenStream ListenDatagram ListenSequentialPacket ListenFIFO ListenSpecial ListenNetlink
        ListenMessageQueue ListenUSBFunction SocketProtocol BindIPv6Only Backlog BindToDevice SocketUser
        SocketGroup SocketMode DirectoryMode Accept Writable FlushPending MaxConnections MaxConnectionsPerSource
        KeepAlive KeepAliveTimeSec KeepAliveIntervalSec KeepAliveProbes NoDelay Priority DeferAcceptSec ReceiveBuffer
        SendBuffer IPTOS IPTTL Mark ReusePort SmackLabel SELinuxContextFromNet PipeSize MessageQueueMaxMessages
        MessageQueueMessageSize FreeBind Transparent Broadcast PassCredentials PassSecurity PassPacketInfo
        Timestamping TCPCongestion ExecStartPre ExecStartPost ExecStopPre ExecStopPost TimeoutSec Service
        RemoveOnStop Symlinks FileDescriptorName TriggerLimitIntervalSec TriggerLimitBurst PollLimitIntervalSec
        PollLimitBurst""".split(),
    "Timer": """OnActiveSec OnBootSec OnStartupSec OnUnitActiveSec OnUnitInactiveSec OnCalendar AccuracySec
        RandomizedDelaySec FixedRandomDelay OnClockChange OnTimezoneChange Unit Persistent WakeSystem
        RemainAfterElapse""".split(),
    "Path": """PathExists PathExistsGlob PathChanged PathModified DirectoryNotEmpty Unit MakeDirectory DirectoryMode
        TriggerLimitIntervalSec TriggerLimitBurst""".split(),
}
# Directives that systemd accepts under [Service] for exec context but live in Unit or others are not listed.

DEPRECATED = {
    "MemoryLimit": ("MemoryMax", "cgroup v1 name, superseded by the unified hierarchy directive"),
    "CPUShares": ("CPUWeight", "cgroup v1 name, superseded by the unified hierarchy directive"),
    "StartupCPUShares": ("StartupCPUWeight", "cgroup v1 name"),
    "BlockIOWeight": ("IOWeight", "cgroup v1 name"),
    "BlockIODeviceWeight": ("IODeviceWeight", "cgroup v1 name"),
    "BlockIOReadBandwidth": ("IOReadBandwidthMax", "cgroup v1 name"),
    "BlockIOWriteBandwidth": ("IOWriteBandwidthMax", "cgroup v1 name"),
    "PermissionsStartOnly": ("ExecStart=+ / ExecStartPre=+ prefixes", "deprecated; use the + prefix on the commands that need root"),
    "StartLimitInterval": ("StartLimitIntervalSec", "old spelling"),
    "StartLimitBurst@Service": ("[Unit] StartLimitBurst", "belongs in [Unit] on systemd 229+"),
    "OnFailureIsolate": ("OnFailureJobMode=isolate", "removed"),
}

# (directive, expected value check, weight, advice). Weights sum to 100.
HARDENING = [
    ("NoNewPrivileges", "yes", 8, "NoNewPrivileges=yes"),
    ("ProtectSystem", "strict", 8, "ProtectSystem=strict (or full) and ReadWritePaths= for what must be writable"),
    ("ProtectHome", "yes", 6, "ProtectHome=yes (read-only or tmpfs also count)"),
    ("PrivateTmp", "yes", 6, "PrivateTmp=yes"),
    ("PrivateDevices", "yes", 6, "PrivateDevices=yes"),
    ("ProtectKernelTunables", "yes", 5, "ProtectKernelTunables=yes"),
    ("ProtectKernelModules", "yes", 5, "ProtectKernelModules=yes"),
    ("ProtectKernelLogs", "yes", 3, "ProtectKernelLogs=yes"),
    ("ProtectControlGroups", "yes", 4, "ProtectControlGroups=yes"),
    ("ProtectClock", "yes", 1, "ProtectClock=yes"),
    ("ProtectHostname", "yes", 1, "ProtectHostname=yes"),
    ("RestrictAddressFamilies", "set", 6, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"),
    ("RestrictNamespaces", "yes", 5, "RestrictNamespaces=yes"),
    ("RestrictRealtime", "yes", 3, "RestrictRealtime=yes"),
    ("RestrictSUIDSGID", "yes", 4, "RestrictSUIDSGID=yes"),
    ("LockPersonality", "yes", 3, "LockPersonality=yes"),
    ("MemoryDenyWriteExecute", "yes", 4, "MemoryDenyWriteExecute=yes (breaks JIT runtimes: Node, Java, .NET; leave off for those)"),
    ("SystemCallFilter", "set", 8, "SystemCallFilter=@system-service and SystemCallErrorNumber=EPERM"),
    ("SystemCallArchitectures", "native", 2, "SystemCallArchitectures=native"),
    ("CapabilityBoundingSet", "set", 6, "CapabilityBoundingSet= (empty) or only the capabilities you need"),
    ("UserOrDynamic", "yes", 3, "DynamicUser=yes or User=<unprivileged account>"),
    ("UMask", "set", 1, "UMask=0077"),
    ("ProtectProc", "invisible", 2, "ProtectProc=invisible and ProcSubset=pid"),
]


def parse_unit(text):
    """Return (sections, items). sections: name -> {key: [(value, lineno)]}; items: ordered list
    of (section, key, value, lineno). Handles comments, continuation lines and empty assignment
    (which resets a list directive)."""
    sections, items = {}, []
    section = None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        while line.endswith("\\") and i < len(lines):
            line = line[:-1].rstrip() + " " + lines[i].strip()
            i += 1
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            section = m.group(1)
            sections.setdefault(section, {})
            continue
        if "=" in line and section is not None:
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            sections[section].setdefault(key, []).append((value, lineno))
            items.append((section, key, value, lineno))
        elif section is None:
            items.append((None, None, line, lineno))
    return sections, items


def last(sections, section, key):
    vals = sections.get(section, {}).get(key)
    return vals[-1][0] if vals else None


def truthy(value):
    return value is not None and value.lower() in ("yes", "true", "1", "on")


def finding(sev, rule, line, msg, fix=None):
    return {"severity": sev, "rule": rule, "line": line, "message": msg, "fix": fix}


def lint_structure(sections, items, kind):
    out = []
    for section, key, value, lineno in items:
        if section is None:
            out.append(finding("error", "assignment-outside-section", lineno,
                               "assignment before any [Section] header", "move it under a section header"))
    for name in sections:
        if name not in KNOWN and not name.startswith("X-"):
            close = difflib.get_close_matches(name, KNOWN.keys(), n=1, cutoff=0.7)
            out.append(finding("warn", "unknown-section", None, "unknown section [%s]" % name,
                               "did you mean [%s]?" % close[0] if close else "rename or prefix with X-"))
    for section, key, value, lineno in items:
        if section is None or section not in KNOWN or key.startswith("X-"):
            continue
        dep_key = key + "@" + section
        if dep_key in DEPRECATED:
            repl, why = DEPRECATED[dep_key]
            out.append(finding("warn", "wrong-section", lineno, "%s in [%s]: %s" % (key, section, why),
                               "use %s" % repl))
            continue
        if key in DEPRECATED:
            repl, why = DEPRECATED[key]
            out.append(finding("warn", "deprecated", lineno, "%s is deprecated: %s" % (key, why), "use %s" % repl))
            continue
        if key in KNOWN[section]:
            continue
        # present in another section?
        elsewhere = [s for s in KNOWN if key in KNOWN[s] and s != section]
        if elsewhere:
            out.append(finding("error", "wrong-section", lineno,
                               "%s belongs in [%s], not [%s]; systemd ignores it here" % (key, elsewhere[0], section),
                               "move it to [%s]" % elsewhere[0]))
            continue
        close = difflib.get_close_matches(key, KNOWN[section], n=1, cutoff=0.8)
        if close:
            out.append(finding("error", "unknown-directive", lineno,
                               "unknown directive %s in [%s]; systemd ignores it" % (key, section),
                               "did you mean %s?" % close[0]))
        elif key.lower() in (k.lower() for k in KNOWN[section]):
            real = [k for k in KNOWN[section] if k.lower() == key.lower()][0]
            out.append(finding("error", "wrong-case", lineno, "directive names are case sensitive: %s" % key,
                               "use %s" % real))
    return out


def lint_service(sections, items):
    out = []
    svc = sections.get("Service")
    if svc is None:
        return [finding("error", "no-service-section", None, "a .service unit needs a [Service] section", "add [Service]")]
    stype = (last(sections, "Service", "Type") or "simple").lower()
    exec_start = svc.get("ExecStart", [])
    if not exec_start and stype != "oneshot":
        out.append(finding("error", "no-execstart", None, "no ExecStart= (required unless Type=oneshot)", "add ExecStart=/absolute/path ..."))
    for value, lineno in exec_start + svc.get("ExecStartPre", []) + svc.get("ExecStop", []) + svc.get("ExecReload", []):
        cmd = value.lstrip("-@+!:")
        if cmd and not cmd.startswith("/") and not cmd.startswith("$"):
            out.append(finding("error", "relative-exec", lineno,
                               "executable path must be absolute: %s" % cmd.split()[0],
                               "use the full path, e.g. /usr/bin/%s" % cmd.split()[0]))
        if re.search(r"[|&;<>]", cmd) and not cmd.startswith("/bin/sh") and not cmd.startswith("/bin/bash"):
            out.append(finding("warn", "shell-syntax", lineno,
                               "systemd does not run a shell: pipes, redirects and ; are passed as arguments",
                               "wrap in /bin/sh -c '...' if you need shell syntax"))
    if len(exec_start) > 1 and stype != "oneshot":
        out.append(finding("error", "multiple-execstart", exec_start[1][1],
                           "multiple ExecStart= lines are only allowed with Type=oneshot", "use ExecStartPre= or Type=oneshot"))
    if stype == "forking" and "PIDFile" not in svc:
        out.append(finding("warn", "forking-no-pidfile", None, "Type=forking without PIDFile= makes main-PID guessing fragile", "add PIDFile=/run/<name>.pid"))
    if stype == "notify" and "NotifyAccess" in svc and last(sections, "Service", "NotifyAccess") == "none":
        out.append(finding("error", "notify-access-none", None, "Type=notify with NotifyAccess=none can never become ready", "use NotifyAccess=main"))
    if stype in ("simple", "exec", "notify", "forking", "dbus", "idle") and "Restart" not in svc:
        out.append(finding("warn", "no-restart", None, "no Restart= policy: a crash leaves the service down", "Restart=on-failure and RestartSec=5"))
    elif last(sections, "Service", "Restart") == "always" and "RestartSec" not in svc:
        out.append(finding("info", "restart-no-delay", None, "Restart=always without RestartSec= can spin on a crash loop (default 100ms)", "RestartSec=5"))
    if "User" not in svc and not truthy(last(sections, "Service", "DynamicUser")):
        out.append(finding("warn", "runs-as-root", None, "no User= or DynamicUser=: service runs as root", "User=<service-account> or DynamicUser=yes"))
    for value, lineno in svc.get("Environment", []):
        if re.search(r"(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)\s*=\s*\S+", value, re.I):
            out.append(finding("warn", "secret-in-unit", lineno,
                               "secret in Environment= is world-readable via systemctl show",
                               "use EnvironmentFile= (mode 0600) or LoadCredential="))
    if "StandardOutput" in svc and last(sections, "Service", "StandardOutput") in ("syslog", "syslog-console"):
        out.append(finding("info", "deprecated-syslog-output", None, "StandardOutput=syslog is deprecated", "use journal"))
    if stype == "oneshot" and "RemainAfterExit" not in svc and "Restart" in svc and last(sections, "Service", "Restart") == "always":
        out.append(finding("error", "oneshot-restart-always", None, "Type=oneshot cannot use Restart=always", "use on-failure or a timer"))
    for key in ("TimeoutStartSec", "TimeoutStopSec", "RestartSec"):
        v = last(sections, "Service", key)
        if v and not re.fullmatch(r"(infinity|\d+(\.\d+)?\s*(us|ms|s|sec|min|m|h|d|w)?(\s*\d+\s*(us|ms|s|sec|min|m|h|d|w))*)", v.strip()):
            out.append(finding("error", "bad-time-value", sections["Service"][key][-1][1], "%s=%s is not a valid time span" % (key, v), "e.g. 30s, 5min"))
    return out


def lint_unit_install(sections, kind):
    out = []
    unit = sections.get("Unit")
    if unit is None or "Description" not in unit:
        out.append(finding("info", "no-description", None, "no Description= in [Unit]", "add a one-line Description="))
    after = " ".join(v for v, _ in (unit or {}).get("After", []))
    wants = " ".join(v for v, _ in (unit or {}).get("Wants", []) + (unit or {}).get("Requires", []))
    if "network.target" in after and "network-online.target" not in after:
        out.append(finding("info", "network-target", None,
                           "After=network.target does not wait for connectivity",
                           "if the service needs the network at start: After=network-online.target and Wants=network-online.target"))
    if "network-online.target" in after and "network-online.target" not in wants:
        out.append(finding("warn", "network-online-no-wants", None,
                           "After=network-online.target has no effect without Wants=network-online.target",
                           "add Wants=network-online.target"))
    install = sections.get("Install")
    if kind in ("service", "timer", "socket", "path") and install is None:
        out.append(finding("info", "no-install", None, "no [Install] section: `systemctl enable` will do nothing",
                           "add [Install] with WantedBy=multi-user.target"))
    for value, lineno in (install or {}).get("WantedBy", []):
        for target in value.split():
            if target in ("multi-user.target", "default.target", "graphical.target", "timers.target", "sockets.target", "paths.target"):
                continue
            if target.endswith(".target") or target.endswith(".service"):
                continue
            common = ["multi-user.target", "default.target", "graphical.target", "timers.target", "sockets.target"]
            close = difflib.get_close_matches(target, common, n=1, cutoff=0.7)
            out.append(finding("warn", "bad-wantedby", lineno, "WantedBy=%s is not a unit name" % target,
                               "did you mean %s?" % close[0] if close else "use a unit name such as multi-user.target"))
    return out


def hardening(sections):
    svc = sections.get("Service", {})
    def has(k): return k in svc

    def ok(directive, expect):
        v = last(sections, "Service", directive)
        if directive == "UserOrDynamic":
            return has("User") and last(sections, "Service", "User") not in ("root", "0") or truthy(last(sections, "Service", "DynamicUser"))
        if v is None:
            return False
        if expect == "yes":
            return truthy(v)
        if expect == "strict":
            return v.lower() in ("strict", "full", "yes", "true")
        if expect == "set":
            if directive == "CapabilityBoundingSet":
                return True  # explicitly set (even empty) counts
            return bool(v.strip())
        if expect == "native":
            return v.strip().lower() == "native"
        if expect == "invisible":
            return v.strip().lower() in ("invisible", "ptraceable")
        return False

    score, missing = 0, []
    for directive, expect, weight, advice in HARDENING:
        if directive == "ProtectHome":
            good = last(sections, "Service", "ProtectHome") is not None and last(sections, "Service", "ProtectHome").lower() in ("yes", "true", "read-only", "tmpfs")
        else:
            good = ok(directive, expect)
        if good:
            score += weight
        else:
            missing.append({"directive": directive, "weight": weight, "advice": advice})
    missing.sort(key=lambda m: -m["weight"])
    return score, missing


def grade(score):
    return "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"


def lint_text(text, name="unit.service"):
    kind = name.rsplit(".", 1)[-1] if "." in name else "service"
    sections, items = parse_unit(text)
    findings = lint_structure(sections, items, kind)
    findings += lint_unit_install(sections, kind)
    result = {"file": name, "kind": kind, "score": None, "grade": None, "missing": [], "findings": findings}
    if kind == "service":
        findings += lint_service(sections, items)
        score, missing = hardening(sections)
        result.update(score=score, grade=grade(score), missing=missing)
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["line"] or 0))
    return result


class Palette:
    def __init__(self, on):
        self.on = on

    def p(self, code, t):
        return "\x1b[%sm%s\x1b[0m" % (code, t) if self.on else t


def bar(score, width=20):
    filled = round(score / 100 * width)
    return "#" * filled + "." * (width - filled)


def render(result, pal, show_fix=True):
    lines = [pal.p("1", result["file"])]
    if result["score"] is not None:
        s = result["score"]
        color = "32" if s >= 70 else "33" if s >= 40 else "31"
        lines.append("  hardening  %s  %s/100  grade %s" % (pal.p(color, bar(s)), s, result["grade"]))
    if not result["findings"]:
        lines.append("  " + pal.p("32", "no lint findings"))
    tags = {"error": "31", "warn": "33", "info": "90"}
    for f in result["findings"]:
        where = ("line %d" % f["line"]).ljust(8) if f["line"] else "        "
        lines.append("  %s %s %s" % (pal.p(tags[f["severity"]], f["severity"].upper().ljust(5)), pal.p("90", where), f["message"]))
        if f["fix"] and show_fix:
            lines.append("      " + pal.p("90", "fix: " + f["fix"]))
    if result["missing"] and show_fix:
        lines.append("")
        lines.append("  " + pal.p("1", "add to [Service] (biggest gains first):"))
        for m in result["missing"][:8]:
            lines.append("    %s  %s" % (pal.p("33", ("+%d" % m["weight"]).rjust(3)), m["advice"]))
        if len(result["missing"]) > 8:
            lines.append(pal.p("90", "    ... and %d more (--json for all)" % (len(result["missing"]) - 8)))
    return "\n".join(lines)


def collect(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, names in os.walk(p):
                for n in sorted(names):
                    if re.search(r"\.(service|socket|timer|path)$", n):
                        files.append(os.path.join(root, n))
        else:
            files.append(p)
    return files


def build_parser():
    a = argparse.ArgumentParser(prog="unitcheck", description="Static linter and hardening scorer for systemd unit files. Zero dependencies.")
    a.add_argument("--version", action="version", version="unitcheck " + VERSION)
    a.add_argument("paths", nargs="+", help="unit files or directories (use - for stdin)")
    a.add_argument("--min-score", type=int, help="exit 1 if any service's hardening score is below this")
    a.add_argument("--fail-on", choices=["error", "warn", "info"], default="error", help="lowest finding severity that fails the run (default error)")
    a.add_argument("--no-fix", action="store_true", help="hide fix hints and suggestions")
    a.add_argument("--json", action="store_true")
    a.add_argument("--no-color", dest="color", action="store_false")
    return a


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.min_score is not None and not 0 <= args.min_score <= 100:
        print("unitcheck: --min-score must be between 0 and 100", file=sys.stderr)
        return 2
    results = []
    for path in collect(args.paths):
        try:
            if path == "-":
                text, name = sys.stdin.read(), "stdin.service"
            else:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                name = path
        except OSError as exc:
            print("unitcheck: %s" % exc, file=sys.stderr)
            return 2
        results.append(lint_text(text, name))
    if not results:
        print("unitcheck: no unit files found", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        pal = Palette(args.color and (sys.stdout.isatty() or os.environ.get("UNITCHECK_FORCE_COLOR") == "1"))
        print("\n\n".join(render(r, pal, not args.no_fix) for r in results))
    threshold = SEV_ORDER[args.fail_on]
    failed = any(SEV_ORDER[f["severity"]] >= threshold for r in results for f in r["findings"])
    if args.min_score is not None and any(r["score"] is not None and r["score"] < args.min_score for r in results):
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
