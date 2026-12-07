# Sample Logs

Logs are created at runtime in the `logs/` directory. Example session:

```json
{"src_ip": "192.168.1.100", "src_port": 54321, "start_time": "2026-11-23T16:30:00+00:00", "username": "admin", "password": "password123", "end_time": "2026-11-23T16:30:05+00:00"}
```

Generate a report:
```bash
python3 honeypot.py --report logs/
```