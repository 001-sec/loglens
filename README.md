# loglens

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
MIT
