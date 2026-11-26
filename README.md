<p align="center">
  <img src="assets/banner.png" alt="loglens" width="100%">
</p>

# loglens

**Security log analyzer for web and SSH logs.** Single file, Python 3 standard library only, zero dependencies.

<p>
  <a href="https://001-sec.github.io/loglens/"><img alt="site" src="https://img.shields.io/badge/site-001--sec.github.io%2Floglens-ff2d47?style=flat-square"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.8%2B-ff5c70?style=flat-square">
  <img alt="deps" src="https://img.shields.io/badge/dependencies-none-2b2b35?style=flat-square">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-2b2b35?style=flat-square">
</p>

> **Authorized use only.** Analyze only logs you are authorized to access. It is a verification instrument for defenders and learners, in the same category as open-source scanners and audit utilities.

## Quickstart

```bash
curl -O https://raw.githubusercontent.com/001-sec/loglens/main/loglens.py
python3 loglens.py --help
```

Landing page: https://001-sec.github.io/loglens/

A security-focused log analyzer for web access logs and auth logs. Finds brute-force attempts, directory enumeration, injection probes, scanner user agents, and error spikes.

## Features
- Parses Apache/Nginx combined access logs and OpenSSH auth logs, mixed in one pass
- Detects SQL injection, path traversal, XSS probes, command injection, scanner user agents (sqlmap, nikto, nuclei, ...) and credential-file requests (.env, .git, id_rsa), with URL-decoding before matching
- Detects SSH brute force and, critically, IPs that brute-forced **and then logged in successfully**
- Top-N tables for client IPs, status classes, and 404 targets (enumeration hunting)
- JSON report output; exit codes 0/1/2 make it usable as a tripwire in cron or CI

## Usage
```
python3 loglens.py /var/log/nginx/access.log
python3 loglens.py /var/log/auth.log
cat /var/log/nginx/access.log | python3 loglens.py -o report.json
```

## Sample output
```
== Security findings ==
  [critical] brute_force        192.0.2.55       x5
  [  medium] sql_injection      198.51.100.23    x1

!! IPs that brute-forced AND later logged in successfully:
  192.0.2.55 - rotate credentials and review session history NOW
```

## License
MIT, see [LICENSE](LICENSE).

## Contributing

Issues and pull requests are welcome. Keep it dependency-free and single-file.

---

<p align="center">Built by <a href="https://github.com/001-sec">001-sec</a></p>
