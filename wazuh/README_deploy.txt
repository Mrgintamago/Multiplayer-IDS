PHASE 5 — WAZUH DEPLOYMENT STEPS
=================================

Run all commands on the Ubuntu VM as root (or with sudo).

1. COPY FILES
-------------
cp /mnt/hgfs/ATMNCDOAN/wazuh/multilayer_ids_decoder.xml \
   /var/ossec/etc/decoders/multilayer_ids_decoder.xml

cp /mnt/hgfs/ATMNCDOAN/wazuh/multilayer_ids_rules.xml \
   /var/ossec/etc/rules/multilayer_ids_rules.xml

2. PATCH OSSEC.CONF
--------------------
# Open the config file and add the localfile block before </ossec_config>
nano /var/ossec/etc/ossec.conf

# Paste this block (also in ossec_localfile_snippet.xml):
#   <localfile>
#     <log_format>json</log_format>
#     <location>/var/log/multilayer_ids/alerts.jsonl</location>
#   </localfile>

3. VALIDATE CONFIG
------------------
/var/ossec/bin/wazuh-logtest -t
# Should exit cleanly with no errors.

/var/ossec/bin/ossec-analysisd -t
# Should print "OK" and exit 0.

4. RESTART MANAGER
------------------
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager   # expect: active

# Confirm rules and decoder loaded:
grep -E "multilayer|100001|100004" /var/ossec/logs/ossec.log | tail -20

5. TEST WITH WAZUH-LOGTEST
---------------------------
/var/ossec/bin/wazuh-logtest

# Paste this line at the prompt and press Enter twice:
{"timestamp":"2026-04-11T12:00:00","verdict":"ATTACK","confidence":0.92,"layers":["L1","L2"],"src_ip":"192.168.100.101","dst_ip":"192.168.100.102","dst_port":22,"proto":"6","flow_dur_us":5000.0}

# Expected output:
#   Decoder: multilayer-ids
#   Rule: 100004 (level 14) — corroborated attack

# Also test single-layer high-confidence:
{"timestamp":"2026-04-11T12:00:01","verdict":"ATTACK","confidence":0.95,"layers":["L2"],"src_ip":"192.168.100.101","dst_ip":"192.168.100.102","dst_port":80,"proto":"6","flow_dur_us":1200.0}
# Expected: Rule 100002 (level 11)

6. VERIFY END-TO-END (live)
----------------------------
# Terminal 1 — tail Wazuh alerts
tail -f /var/ossec/logs/alerts/alerts.json | python3 -c "
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        a = json.loads(line)
        if a.get('rule', {}).get('id', '').startswith('1000'):
            print(a['rule']['id'], a['rule']['level'], a.get('data', {}).get('src_ip'))
    except: pass
"

# Terminal 2 — run the IDS engine
sudo truncate -s 0 /var/log/multilayer_ids/alerts.jsonl
cd /mnt/hgfs/ATMNCDOAN
sudo ~/ids-venv/bin/python run_phase4.py

# Terminal 3 (Kali) — run attacks
sudo bash ~/kali_attacks.sh

7. ACTIVE RESPONSE (OPTIONAL)
-------------------------------
# To auto-block attacker IPs on rule 100004 (level 14, corroborated):
# Add this block to ossec.conf inside <ossec_config>:

# <active-response>
#   <command>firewall-drop</command>
#   <location>local</location>
#   <rules_id>100004</rules_id>
#   <timeout>600</timeout>
# </active-response>

# Then restart wazuh-manager. The built-in firewall-drop script
# calls iptables to block the src_ip for 600 seconds.
# Verify iptables entries during an attack with:
#   iptables -L INPUT -n | grep DROP
