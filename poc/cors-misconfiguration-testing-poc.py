#!/usr/bin/env python3
# cors-misconfiguration-testing-poc.py -- offline origin-check validator.
# LAB-ONLY: no HTTP requests are sent. This is a logic audit of origin-check
# implementations (the server side of the exposure triangle) against an
# adversarial origin set, exactly the "periodic automated scan" the README
# prescribes, run against embedded fixtures instead of a live API.
#
# Scope:          safe. Pure string logic; print-only.
# What it proves:
#   1. Which origin-check styles reflect attacker origins (reflection, null,
#      includes-suffix, regex-dot, unanchored subdomain allowlist).
#   2. Which style survives: the exact-match allowlist.
#   3. The exposure triangle bookkeeping: a route with a broken check is only
#      a finding when ACAC:true and a sensitive payload ride along.
# Expected output:
#   SUMMARY: 5/6 checks broken, exact-allowlist holds; triangle: 1 route with
#            all three sides, 2 smells
# Run: python cors-misconfiguration-testing-poc.py

import re

EVIL_ORIGINS = [
    "https://evil.attacker.tld",          # plain reflection probe
    "null",                                # sandboxed iframe
    "https://target.com.attacker.tld",     # suffix confusion
    "https://attacker-target.com",         # includes() bug
    "https://targetxcom.attacker.tld",     # regex-dot bug
    "https://sub.target.com",              # legitimate subdomain (allowed)
]

class Checks:
    @staticmethod
    def reflection(origin, _allow):        # copies whatever arrived
        return origin
    @staticmethod
    def includes(origin, allow):
        return origin if "target.com" in origin else None
    @staticmethod
    def regex_dot(origin, allow):
        return origin if re.search(r"target.*com", origin) else None
    @staticmethod
    def subdomain_unanchored(origin, allow):
        return origin if re.search(r"target\.com", origin) else None
    @staticmethod
    def exact_allowlist(origin, allow):
        return origin if origin in allow else None
    @staticmethod
    def null_trusting(origin, allow):
        if origin == "null":
            return "null"
        return origin if origin in allow else None

CHECKS = [("reflect-all", Checks.reflection),
          ("includes('target.com')", Checks.includes),
          ("regex target.*com", Checks.regex_dot),
          ("unanchored subdomain list", Checks.subdomain_unanchored),
          ("null-trusting allowlist", Checks.null_trusting),
          ("exact allowlist", Checks.exact_allowlist)]

ALLOW = {"https://target.com", "https://sub.target.com"}

# routes: (path, sets_acac, sensitive) -- the other two triangle sides
ROUTES = [("/api/me", True, True),
          ("/api/weather", True, False),
          ("/api/config", False, False)]

def audit():
    broken = 0
    print("[1] origin-check styles vs adversarial origin set")
    for name, fn in CHECKS:
        accepted = [o for o in EVIL_ORIGINS if fn(o, ALLOW)]
        evil = [o for o in accepted
                if o not in ALLOW and o != "https://sub.target.com"]
        if evil:
            broken += 1
        verdict = "BROKEN" if evil else "holds"
        print("    %-28s %s  e.g. %s" % (name, verdict, evil[:2] or "-"))
    print("[2] exposure triangle bookkeeping (check style: reflect-all)")
    full, smells = 0, 0
    for path, acac, sensitive in ROUTES:
        sides = []
        if acac: sides.append("ACAC:true")
        if sensitive: sides.append("sensitive")
        if fn_accepted(path): sides.append("permissive origin")
        if len(sides) == 3:
            full += 1
            print("    %-14s FINDING triangle complete (%s)"
                  % (path, " + ".join(sides)))
        elif "permissive origin" in sides:
            smells += 1
            print("    %-14s smell -- %s (remove one side, finding collapses)"
                  % (path, " + ".join(sides)))
    return broken, full, smells

def fn_accepted(path="/api/me"):
    return Checks.reflection("https://evil.attacker.tld", ALLOW) is not None

def main():
    print("=== cors-misconfiguration-testing-poc -- offline logic audit ===\n")
    broken, full, smells = audit()
    print("\n--- SUMMARY ---")
    print("SUMMARY: %d/%d checks broken, exact-allowlist holds; triangle: "
          "%d route with all three sides, %d smells"
          % (broken, len(CHECKS), full, smells))

if __name__ == "__main__":
    main()
