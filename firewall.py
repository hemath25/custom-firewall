import datetime

rules = [ 				
    {"ip": "192.168.1.1", "port": 80, "protocol": "TCP", "action": "BLOCK"},
    {"ip": "10.0.0.2", "port": 443, "protocol": "TCP", "action": "ALLOW"},
    {"ip": "172.16.0.1", "port": 22, "protocol": "TCP", "action": "BLOCK"},
]

logs = []
blocked_count = 0
allowed_count = 0

def create_packet(src_ip, dst_ip, port, protocol):
    return {"src_ip": src_ip, "dst_ip": dst_ip, "port": port, "protocol": protocol}

def check_packet(src_ip, port, protocol):
    for rule in rules:
        if rule["ip"] == src_ip and rule["port"] == port and rule["protocol"] == protocol:
            return rule["action"]
    return "ALLOW"

def firewall(src_ip, port, protocol):
    global blocked_count, allowed_count
    action = check_packet(src_ip, port, protocol)
    time = datetime.datetime.now().strftime("%H:%M:%S")
    log = f"[{time}] IP: {src_ip} | Port: {port} | {protocol} --> {action}"
    logs.append(log)
    if action == "BLOCK":
        blocked_count += 1
    else:
        allowed_count += 1
    print(log)

print("=== FIREWALL STARTED ===\n")
firewall("192.168.1.1", 80, "TCP")
firewall("10.0.0.2", 443, "TCP")
firewall("172.16.0.1", 22, "TCP")
firewall("192.168.1.1", 443, "UDP")
firewall("8.8.8.8", 53, "UDP")

print("\n=== FIREWALL SUMMARY ===")
print(f"Total Packets : {len(logs)}")
print(f"Allowed       : {allowed_count} ✅")
print(f"Blocked       : {blocked_count} ❌")
print("========================")