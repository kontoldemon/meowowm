# Wazuh SIEM Integration for Cowrie-X

Cowrie-X writes structured JSONL events that Wazuh decodes natively with its built-in JSON decoder.

## 1. Point the Wazuh Agent at `events.jsonl`

Add this block to `/var/ossec/etc/ossec.conf` on the honeypot host:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/path/to/cowrie-x/var/log/cowrie-x/events.jsonl</location>
</localfile>
```

## 2. Install the Rules on Wazuh Manager

```bash
sudo cp cowriex_rules.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager
```

> Tip: If you already use upstream Cowrie dashboards, set `output.format: "cowrie"` in `configs/cowrie-x.yaml`.
