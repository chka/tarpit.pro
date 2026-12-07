# Security policy

## Reporting a vulnerability

Email security@tarpit.pro. Please include:

- the version (`tarpit-pro version`) and operating system
- what an attacker can do and from where (the open internet, a decoy port, the local
  machine, the platform connection)
- steps or a proof of concept that reproduce it

Do not open a public issue for a vulnerability. Give us a reasonable chance to ship a fix
before you publish; we will agree a date with you and credit you unless you would rather
we did not.

Our machine-readable contact details are at https://tarpit.pro/.well-known/security.txt.

## What we treat as most serious

The agent listens on ports that attackers are invited to connect to, often as root, so
these come first:

1. Anything that lets input received on a decoy port execute code, read or write real
   files, or make the agent connect out. Emulators are designed so that nothing an
   attacker sends is ever executed or fetched.
2. Anything that lets a decoy connection exhaust memory, file descriptors or CPU despite
   the per-service and process-wide limits.
3. Anything that lets a party other than the TarPit.pro platform send the agent commands
   or upgrades it accepts, or that lets the platform make the agent do more than its
   signed command set allows.
4. Anything that lets an attacker get a legitimate address banned, or escape a ban.

## Supported versions

Fixes go into the latest release. The official installers always fetch it, and linked
agents can be upgraded from the dashboard.
