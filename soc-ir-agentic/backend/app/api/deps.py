from collections import defaultdict

user_failure_counter = defaultdict(int)
user_context = defaultdict(lambda: {"known_countries": ["US"], "recent_login_count": 0, "bytes_baseline": 50000})
