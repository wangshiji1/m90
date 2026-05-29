#!/usr/bin/env python3
import os
import random
import time
import sys
from datetime import datetime, timedelta

def generate_app_log_line(level="INFO", hour_offset=0):
    services = ["user-service", "order-service", "payment-service", "gateway", "auth-service"]
    trace_id = "".join(random.choices("0123456789abcdef", k=16))
    span_id = "".join(random.choices("0123456789abcdef", k=8))
    
    base_time = datetime.now() - timedelta(hours=hour_offset)
    ts = base_time.strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0,999):03d}"
    
    messages = {
        "INFO": [
            "User login successful",
            "Order placed successfully",
            "Payment processed",
            "Database query completed",
            "Cache hit for key",
            "API request processed",
            "Health check passed",
            "Configuration reloaded",
        ],
        "WARN": [
            "High memory usage detected",
            "Slow query detected",
            "Connection pool nearly exhausted",
            "Rate limit approaching",
            "Deprecated API endpoint called",
        ],
        "ERROR": [
            "Database connection failed",
            "Null pointer exception",
            "Invalid input received",
            "Authentication failed",
            "Timeout calling downstream service",
            "File not found",
            "Out of memory error",
        ],
        "DEBUG": [
            "Request body:",
            "Query parameters:",
            "Token validated",
            "Session created",
            "Response sent",
        ],
    }
    
    service = random.choice(services)
    msg = random.choice(messages[level])
    return f"{ts} {level} [{service}] [traceId={trace_id}, spanId={span_id}] {msg} user_id={random.randint(1, 10000)}"

def generate_java_stack_trace():
    services = ["com.example.userservice", "com.example.orderservice", "com.example.paymentservice"]
    exceptions = ["NullPointerException", "SQLException", "IOException", "TimeoutException", "IllegalArgumentException"]
    methods = ["getUserById", "processOrder", "validatePayment", "executeQuery", "sendRequest", "parseInput"]
    
    base_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S.") + f"{random.randint(0,999):03d}"
    exc = random.choice(exceptions)
    service = random.choice(services)
    
    lines = [f"{base_time} ERROR [main] {service}.{exc}: Error processing request"]
    
    for i in range(random.randint(5, 20)):
        file_name = f"{random.choice(['UserController', 'OrderService', 'PaymentProcessor', 'DbConnection', 'HttpClient'])}.java"
        method = random.choice(methods)
        lines.append(f"\tat {service}.{method}({file_name}:{random.randint(10, 500)})")
    
    if random.random() > 0.5:
        lines.append(f"Caused by: java.sql.SQLException: Connection refused")
        for i in range(random.randint(2, 5)):
            file_name = random.choice(["JdbcTemplate.java", "DataSource.java", "ConnectionPool.java"])
            lines.append(f"\tat org.springframework.jdbc.{random.choice(['query', 'update', 'execute'])}({file_name}:{random.randint(10, 200)})")
    
    lines.append(f"\t... {random.randint(10, 50)} more")
    return "\n".join(lines)

def generate_python_stack_trace():
    files = ["user/views.py", "order/models.py", "payment/utils.py", "db/connector.py", "api/client.py"]
    functions = ["get_user", "create_order", "process_payment", "execute_sql", "send_http_request"]
    
    lines = ["Traceback (most recent call last):"]
    
    for i in range(random.randint(3, 8)):
        fname = random.choice(files)
        func = random.choice(functions)
        lines.append(f'  File "/app/{fname}", line {random.randint(10, 200)}, in {func}')
        lines.append(f'    {random.choice(["result = db.query(sql)", "resp = client.post(url, data)", "user = User.objects.get(id=user_id)", "validate_input(data)"])}')
    
    exc_type = random.choice(["KeyError", "ValueError", "TypeError", "ConnectionError", "ZeroDivisionError"])
    exc_msg = random.choice(["'user_id' not found", "invalid literal for int() with base 10: 'abc'", "cannot join str and int", "Connection refused", "division by zero"])
    lines.append(f"{exc_type}: {exc_msg}")
    return "\n".join(lines)

def generate_nginx_line(status=None):
    ip = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
    base_time = datetime.now() - timedelta(hours=random.randint(0, 23))
    ts = base_time.strftime("%d/%b/%Y:%H:%M:%S +0000")
    
    if status is None:
        status = random.choice([200, 200, 200, 201, 301, 302, 400, 401, 403, 404, 500, 502, 503])
    
    methods = ["GET", "GET", "GET", "POST", "PUT", "DELETE"]
    method = random.choice(methods)
    paths = ["/api/users", "/api/orders", "/api/payments", "/health", "/static/css/style.css", "/api/products", "/login"]
    path = random.choice(paths)
    size = random.randint(100, 50000)
    referer = "\"-\""
    ua = f"\"Mozilla/5.0 ({random.choice(['Windows NT 10.0', 'Macintosh', 'Linux'])}) AppleWebKit/537.36\""
    request_time = round(random.uniform(0.01, 2.5), 3)
    upstream = f"{random.randint(10, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}:{random.randint(8000, 9000)}"
    
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} {referer} {ua} {request_time} {upstream}'

def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <output_file> <num_lines>")
        print(f"Example: {sys.argv[0]} large.log 1000000")
        sys.exit(1)
    
    output_file = sys.argv[1]
    num_lines = int(sys.argv[2])
    
    start = time.time()
    with open(output_file, "w", encoding="utf-8") as f:
        for i in range(num_lines):
            r = random.random()
            if r < 0.02:
                f.write(generate_java_stack_trace() + "\n\n")
            elif r < 0.04:
                f.write(generate_python_stack_trace() + "\n\n")
            elif r < 0.25:
                level = random.choices(["INFO", "DEBUG", "WARN", "ERROR"], weights=[60, 20, 12, 8])[0]
                f.write(generate_app_log_line(level=level, hour_offset=random.randint(0, 23)) + "\n")
            else:
                f.write(generate_nginx_line() + "\n")
            
            if i > 0 and i % 100000 == 0:
                elapsed = time.time() - start
                speed = i / elapsed
                print(f"  Generated {i:,} lines ({i/num_lines*100:.1f}%), {speed:.0f} lines/s")
    
    elapsed = time.time() - start
    size_mb = round(os.path.getsize(output_file) / 1024 / 1024, 2)
    print(f"\nDone! Generated {num_lines:,} lines in {elapsed:.1f}s")
    print(f"File size: {size_mb:.2f} MB")
    print(f"Average speed: {num_lines/elapsed:.0f} lines/s")

if __name__ == "__main__":
    main()
