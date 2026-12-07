# Test Results

Save WAF test evidence here. Example:

```bash
python3 tests/test_waf.py http://localhost:8080 > results/waf_test_output.txt
```

Include screenshots of:
1. Legitimate request returning 200 OK
2. Attack request returning 403 Forbidden
3. ModSecurity audit log entries