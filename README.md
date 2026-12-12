# Paramiko SSH Honeypot

A from-scratch SSH honeypot built in Python using Paramiko. Built as part of a larger home security lab (an OPNsense/VLAN-segmented network), this project implements its own SSH server, fake shell and simulated filesystem rather than relying on an existing honeypot framework, to capture and log attacker behaviour.

## What it does

- Accepts SSH connections and presents a fake login and interactive shell
- Emulates a filesystem and a range of common Linux commands so a connecting user can "explore" without touching a real system
- Logs every connection, login attempt and command as structured JSON events for later analysis

## Structure

- `main.py` - entry point
- `ssh_honeypot/config.py` - listen port, hostname, log path, host key path
- `ssh_honeypot/server.py` - SSH server setup and connection handling
- `ssh_honeypot/ssh_interface.py` - Paramiko server interface (auth handling, channel requests)
- `ssh_honeypot/session.py` - per-connection session state
- `ssh_honeypot/shell.py` - fake interactive shell
- `ssh_honeypot/filesystem.py` - simulated filesystem
- `ssh_honeypot/local_command.py` - emulated command implementations
- `ssh_honeypot/logger.py` - JSON event logging

## Running it

```
pip install -r requirements.txt
python main.py
```

Listen port, hostname, log file path and host key path are configured in `ssh_honeypot/config.py`. A host key (`host_key.pem`) is generated/supplied separately and is not committed to this repo.

## Background

Built as part of a home lab combining an OPNsense/VLAN-segmented network with custom honeypots, for offensive/defensive security practice.

## Notes

The addresses, passwords and keys inside the fake filesystem are deliberate bait, not real. This was the first honeypot in the lab; the later [Cowrie + LLM honeypot](https://github.com/sitdolor23/cowrie-llm-honeypot) is what runs on the internet.

## License

MIT, see `LICENSE`.
