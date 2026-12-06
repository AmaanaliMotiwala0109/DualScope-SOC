# Reproduce: SOC-005

Same attack run as SOC-003 — see `evidence/SOC-003-ssh-bruteforce/REPRODUCE.md`
for the full command. The specific finding for this scenario is the
credential Hydra recovers:

```
[22][ssh] host: 192.168.56.20   login: bruteuser2   password: qwerty
```

`qwerty` is present near the top of `rockyou.txt`, so it is found almost
immediately regardless of throttle settings. No separate attack run is
needed to reproduce this finding beyond SOC-003's.

See `scenarios/SOC-005-weak-password-rockyou.md` for the full write-up.
