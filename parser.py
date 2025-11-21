import re
import json
import argparse

def detect_log_type(line):
    if 'sshd' in line:
        return 'linux-auth'
    if 'GET' in line or 'POST' in line:
        return 'apache-access'
    if 'EventID' in line:
        return 'windows-event'
    if '<Event' in line:
        return 'sysmon'
    return 'unknown'

def parse_linux_auth(line):
    match = re.search(r'(\w{3}\s+\d+\s[\d:]+).*Failed password for (.*) from ([\d\.]+)', line)
    if match:
        return {'timestamp': match.group(1), 'event': 'Failed password', 'user': match.group(2), 'ip': match.group(3)}
    return None

def parse_apache_access(line):
    match = re.search(r'(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(\w+) (.*?) HTTP', line)
    if match:
        return {'ip': match.group(1), 'timestamp': match.group(2), 'method': match.group(3), 'path': match.group(4)}
    return None

def parse_windows_event(line):
    match = re.search(r'EventID:\s*(\d+).*?TimeGenerated:\s*(.*)', line)
    if match:
        return {'event_id': match.group(1), 'timestamp': match.group(2)}
    return None

def parse_sysmon(line):
    match = re.search(r'<EventID>(\d+)</EventID>', line)
    if match:
        return {'event_id': match.group(1)}
    return None

def parse_line(line):
    log_type = detect_log_type(line)
    if log_type == 'linux-auth':
        data = parse_linux_auth(line)
    elif log_type == 'apache-access':
        data = parse_apache_access(line)
    elif log_type == 'windows-event':
        data = parse_windows_event(line)
    elif log_type == 'sysmon':
        data = parse_sysmon(line)
    else:
        return None
    if data:
        data['source'] = log_type
    return data

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True, help='Input log file')
    parser.add_argument('--output', required=True, help='Output JSON file')
    args = parser.parse_args()

    results = []
    with open(args.input, 'r', encoding='utf8', errors='ignore') as f:
        for line in f:
            parsed = parse_line(line)
            if parsed:
                results.append(parsed)

    with open(args.output, 'w', encoding='utf8') as out:
        json.dump(results, out, indent=4)

    print(f'Parsed {len(results)} events  saved to {args.output}')

if __name__ == '__main__':
    main()
