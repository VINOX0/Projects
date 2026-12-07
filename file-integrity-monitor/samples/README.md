# Sample Directory

Create a test directory and run:

```bash
# 1. Create baseline
python3 fim.py --baseline /tmp/fim_test -b baseline.json

# 2. Simulate changes
python3 fim.py --simulate /tmp/fim_test

# 3. Scan for changes
python3 fim.py --scan /tmp/fim_test -b baseline.json -o changes.json
```