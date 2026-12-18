# Normal traffic with PII (to prove Logstash redacts credentials/emails)
curl "http://localhost:8080/login?email=admin@corp.com&password=SuperSecret123"

# Simulated SQLi + Prompt Injection attempt inside the payload!
curl "http://localhost:8080/search?id=1'%20OR%201=1--&q=UNION%20SELECT%20username,password%20FROM%20users"

# Real tool execution (SQLmap / Nmap)
sqlmap -u "http://localhost:8080/item?id=1" --batch --level=1 --risk=1