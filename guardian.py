import csv
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"


def load_config():
    with open("desired_state.yaml", "r") as f:
        policy = yaml.safe_load(f)
    with open("inventory.yaml", "r") as f:
        inv = yaml.safe_load(f)

    devices = []
    common_vars = inv.get("all", {}).get("vars", {})
    children = inv.get("all", {}).get("children", {})

    for role in ["routers", "switches"]:
        hosts = children.get(role, {}).get("hosts", {})
        for name, data in hosts.items():
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": data["ansible_host"],
                    "username": common_vars.get("ansible_user", "andre"),
                    "password": common_vars.get("ansible_password", "nando"),
                    "secret": common_vars.get("ansible_become_password", "nando"),
                },
            })
    return policy, devices


def check_hostname(conn, dev_name, xyz):
    expected = f"{dev_name}-{xyz}"
    prompt = conn.find_prompt()
    actual = prompt.rstrip("#>").strip()
    if actual == expected:
        return {"code": "GS-01", "item": "hostname", "expected": expected, "actual": expected, "status": "COMPLIANT"}
    return {"code": "GS-01", "item": "hostname", "expected": expected, "actual": f"renamed to {actual}", "status": "DRIFT"}


def check_syslog(conn, syslog_ip):
    expected = f"logging host {syslog_ip}"
    out = conn.send_command("show running-config | include logging host")
    if expected in out:
        return {"code": "GS-02", "item": "syslog", "expected": expected, "actual": expected, "status": "COMPLIANT"}
    actual = out.strip() if out.strip() else "missing"
    return {"code": "GS-02", "item": "syslog", "expected": expected, "actual": actual, "status": "DRIFT"}


def check_loopback(conn, lb_policy):
    lb_name = lb_policy["name"]
    exp_ip = lb_policy["ip"]
    exp_desc = lb_policy["description"]
    expected = f"up + {exp_ip} + {exp_desc}"

    out = conn.send_command(f"show running-config interface {lb_name}")
    brief = conn.send_command(f"show ip interface brief {lb_name}")

    if "Invalid input" in out or not out.strip():
        actual, status = "missing", "DRIFT"
    elif "administratively down" in brief.lower():
        actual, status = "shutdown", "DRIFT"
    elif exp_ip not in out:
        actual, status = "wrong IP", "DRIFT"
    elif f"description {exp_desc}" not in out:
        desc_line = [l.strip() for l in out.splitlines() if "description" in l]
        actual = desc_line[0].replace("description ", "renamed to ") if desc_line else "missing description"
        status = "DRIFT"
    else:
        actual, status = "OK", "COMPLIANT"

    return {"code": "GS-03", "item": lb_name, "expected": expected, "actual": actual, "status": status}


def check_vlan(conn, vlan_policy):
    vid = str(vlan_policy["id"])
    vname = vlan_policy["name"]
    out = conn.send_command(f"show vlan id {vid}")

    if "not found" in out.lower() or "invalid" in out.lower() or not out.strip():
        actual, status = "missing", "DRIFT"
    elif vname not in out:
        actual_name = "unknown"
        for line in out.splitlines():
            if line.strip().startswith(vid):
                parts = line.split()
                if len(parts) >= 2:
                    actual_name = parts[1]
                break
        actual, status = f"renamed to {actual_name}", "DRIFT"
    else:
        actual, status = vname, "COMPLIANT"

    return {"code": "GS-04", "item": f"VLAN {vid}", "expected": vname, "actual": actual, "status": status}


def poll_device(dev, policy):
    xyz = str(policy["npm_xyz"])
    syslog_ip = policy["syslog_server"]
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            conn.enable()
            checks = [
                check_hostname(conn, dev["name"], xyz),
                check_syslog(conn, syslog_ip),
            ]
            if dev["role"] == "routers":
                checks.append(check_loopback(conn, policy["router_policy"]["loopback"]))
            else:
                checks.append(check_vlan(conn, policy["switch_policy"]["critical_vlan"]))
        return dev["name"], checks, None
    except Exception as e:
        return dev["name"], [], str(e)


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        futures = [pool.submit(poll_device, d, policy) for d in devices]
        return [f.result() for f in futures]


def main():
    policy, devices = load_config()
    xyz = str(policy["npm_xyz"])
    poll_interval = policy["guardian"]["poll_interval"]
    csv_file = f"monitoring_log_{xyz}.csv"

    if not os.path.exists(csv_file):
        with open(csv_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])

    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {poll_interval}s")

    cycle = 0
    while True:
        cycle += 1
        ts = datetime.now()
        print(f"\n[{ts}] === cycle {cycle} ===")

        t0 = time.time()
        results = poll_all(devices, policy)
        elapsed = time.time() - t0

        with open(csv_file, "a", newline="") as f:
            writer = csv.writer(f)
            for dev_name, checks, err in results:
                if err:
                    print(f"[UNREACHABLE] {dev_name}: {err}")
                    writer.writerow([ts, cycle, dev_name, "CONN", "ssh", "reachable", err, "UNREACHABLE", "NONE"])
                else:
                    for c in checks:
                        tag = "[OK]" if c["status"] == "COMPLIANT" else "[DRIFT]"
                        detail = c["item"] if tag == "[OK]" else f"{c['item']}: expected {c['expected']}, actual {c['actual']}"
                        print(f"{tag:<7} {dev_name:<5} {c['code']} {detail}")
                        writer.writerow([
                            ts, cycle, dev_name, c["code"], c["item"],
                            c["expected"], c["actual"], c["status"], "NONE"
                        ])

        print(f"polled {len(devices)} devices in {elapsed:.1f}s")
        time.sleep(poll_interval)


if __name__ == "__main__":
    main()