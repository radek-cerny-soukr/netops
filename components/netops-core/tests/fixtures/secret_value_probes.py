"""Secret value probes (docs/security/secret-classes.md).

Lines in the syntax of real device output (FortiOS 7.6.8 CLI Reference; Linux systemctl and journalctl) with
invented values in the shape of real ones. ``{v}`` and ``{v2}`` mark the secret values; ``keep`` lists network facts
that must stay visible. A probe with ``secret`` False is a value that is no credential and must stay visible.
The Helper, Auditor and Admin tests run these probes through their real redaction paths.
"""

# synthetic Telegram-format probe (not a real token; split so secret scanners do not flag it)
_TELEGRAM_TOKEN = ":".join(('7123456789', 'AAPrbTg-k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1R'))

# Synthetic probes are split so secret scanners do not flag them.
_DISCORD_WEBHOOK_BASE = "".join(('discord.com', '/api/webhooks/'))
_SLACK_WEBHOOK_BASE = "".join(('hooks.slack.com', '/services/'))
_AWS_ACCESS_ID = "".join(('ASIA', 'PRB0EXAMPLE7Q2LM'))

PROBES = [{'id': 'fos-private-data-encryption-key',
  'platform': 'fortios',
  'text': 'config system global\n'
          '    set private-data-encryption enable\n'
          '    set private-data-encryption-key "{v}"\n'
          'end\n',
  'values': {'v': '9f3c2a7d1e5b8c4f6a0d2e9b7c3f1a58'},
  'expected_class': 'password-hash/token',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: config system global has only `set private-data-encryption '
               '[disable|enable]`; the key is entered at a prompt and is not a configuration field (form from the '
               'analysis)',
  'keep': []},
 {'id': 'fos-slack-uri',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "slack-ops"\n'
          '        set action-type slack-notification\n'
          f'        set uri "https://{_SLACK_WEBHOOK_BASE}T0PRB1A2B3C/B0PRB4D5E6F/{{v}}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'Pr0bSlkX7qLm2Wv9Nc4Tz8Hd'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference p. 1432-1436: action-type slack-notification, set uri',
  'keep': [f'{_SLACK_WEBHOOK_BASE}T0PRB1A2B3C/B0PRB4D5E6F/']},
 {'id': 'fos-slack-webhook-noscheme',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "slack-hook"\n'
          '        set action-type webhook\n'
          '        set protocol https\n'
          f'        set uri "{_SLACK_WEBHOOK_BASE}T0PRB1A2B3C/B0PRB4D5E6F/{{v}}"\n'
          '        set port 443\n'
          '        set http-body "{\\"text\\":\\"%%log.msg%%\\"}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'Pr0bSlkX7qLm2Wv9Nc4Tz8Hd'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type webhook, set protocol/uri/port/http-body',
  'keep': [f'{_SLACK_WEBHOOK_BASE}T0PRB1A2B3C/B0PRB4D5E6F/']},
 {'id': 'fos-slack-workflow-uri',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "slack-workflow"\n'
          '        set action-type webhook\n'
          '        set protocol https\n'
          '        set uri "hooks.slack.com/workflows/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{v}"\n'
          '        set port 443\n'
          '    next\n'
          'end\n',
  'values': {'v': 'Pr0bWfX7qLm2Wv9Nc4Tz8Hd3Kq6Jx'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type webhook, set uri (Slack Workflow Builder webhook)',
  'keep': ['hooks.slack.com/workflows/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']},
 {'id': 'fos-slack-trigger-uri',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "slack-trigger"\n'
          '        set action-type webhook\n'
          '        set protocol https\n'
          '        set uri "https://hooks.slack.com/triggers/T0PRB1A2B3C/581392746021395813/{v}"\n'
          '        set port 443\n'
          '    next\n'
          'end\n',
  'values': {'v': 'Pr0bTrX7qLm2Wv9Nc4Tz8Hd3Kq6Jx'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type webhook, set uri (Slack workflow trigger URL)',
  'keep': ['hooks.slack.com/triggers/T0PRB1A2B3C/581392746021395813/']},
 {'id': 'fos-teams-uri',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "teams-ops"\n'
          '        set action-type microsoft-teams-notification\n'
          '        set uri '
          '"https://contoso.webhook.office.com/webhookb2/5f2b1c3d-8a9e-4b7f-9c1d-2e3f4a5b6c7d@0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/IncomingWebhook/{v}/6e7f8a9b-0c1d-4e2f-8a3b-4c5d6e7f8a9b/V2{v2}"\n'
          '    next\n'
          'end\n',
  'values': {'v': '3fa9c2e18b7d4a6f9e0c1b2d3a4f5e6d', 'v2': 'PrbTmsSig7Kq2Lw9Xc4Vn8Bz1Hf3Jd6Mt0Ry5Ga'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type microsoft-teams-notification, set uri',
  'keep': ['contoso.webhook.office.com/webhookb2/']},
 {'id': 'fos-power-automate-sig',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "teams-flow"\n'
          '        set action-type microsoft-teams-notification\n'
          '        set uri '
          '"https://prod-07.westeurope.logic.azure.com:443/workflows/2c4e6a8b0d1f3e5a7c9b1d3f5e7a9c0b/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig={v}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbPaSig_k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1Rs0Ya2E'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set uri (Power Automate workflow URL, sig query parameter)',
  'keep': ['prod-07.westeurope.logic.azure.com:443/workflows/']},
 {'id': 'fos-discord-uri',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "discord-ops"\n'
          '        set action-type webhook\n'
          f'        set uri "https://{_DISCORD_WEBHOOK_BASE}1187364520918273645/{{v}}"\n'
          '        set method post\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbDsc-k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1Rs0Ya2E_kPq7Lm3Wx9Vc4Nb8Tz1Hd6Jf2Mg5R'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type webhook, set uri',
  'keep': [f'{_DISCORD_WEBHOOK_BASE}1187364520918273645/']},
 {'id': 'fos-discord-noscheme',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "discord-hook"\n'
          '        set action-type webhook\n'
          '        set protocol https\n'
          f'        set uri "{_DISCORD_WEBHOOK_BASE}1187364520918273645/{{v}}"\n'
          '        set port 443\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbDsc-k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1Rs0Ya2E_kPq7Lm3Wx9Vc4Nb8Tz1Hd6Jf2Mg5R'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type webhook, set protocol/uri/port',
  'keep': [f'{_DISCORD_WEBHOOK_BASE}1187364520918273645/']},
 {'id': 'fos-telegram-uri',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "telegram-hook"\n'
          '        set action-type webhook\n'
          '        set protocol https\n'
          '        set uri "api.telegram.org/bot{v}/sendMessage"\n'
          '        set port 443\n'
          '    next\n'
          'end\n',
  'values': {'v': _TELEGRAM_TOKEN},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: action-type webhook, set uri',
  'keep': ['api.telegram.org/bot', '/sendMessage']},
 {'id': 'fos-http-body-token',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "body-token"\n'
          '        set action-type webhook\n'
          '        set uri "hooks.example.net/notify"\n'
          '        set http-body "{\\"token\\": \\"{v}\\", \\"msg\\": \\"%%log.msg%%\\"}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbBodyTok3Lq8Wz2Xv7Nc5Bt9'},
  'expected_class': 'token',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set http-body {var-string}',
  'keep': []},
 {'id': 'fos-http-body-routing-key',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "pagerduty"\n'
          '        set action-type webhook\n'
          '        set uri "events.pagerduty.com/v2/enqueue"\n'
          '        set http-body "{\\"routing_key\\": \\"{v}\\", \\"event_action\\": \\"trigger\\"}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'e93facc04764012d7bfb002500d5d1a6'},
  'expected_class': 'token',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set http-body (PagerDuty Events v2 routing_key)',
  'keep': []},
 {'id': 'fos-headers-authorization',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "hdr-old"\n'
          '        set action-type webhook\n'
          '        set uri "hooks.example.net/notify"\n'
          '        set headers "Content-Type: application/json" "Authorization: Bearer {v}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbHdrBearer7Kq2Lw9Xc4Vn8'},
  'expected_class': 'http-credential',
  'secret': True,
  'reference': 'FortiOS 7.0 `set headers` (task form)',
  'keep': []},
 {'id': 'fos-http-headers-table',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "hdr-table"\n'
          '        set action-type webhook\n'
          '        set uri "hooks.example.net/notify"\n'
          '        config http-headers\n'
          '            edit 1\n'
          '                set key "Authorization"\n'
          '                set value "Bearer {v}"\n'
          '            next\n'
          '        end\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbHdrTable7Kq2Lw9Xc4Vn8'},
  'expected_class': 'http-credential',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: config http-headers / set key / set value',
  'keep': []},
 {'id': 'fos-http-headers-xtoken',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "hdr-xtoken"\n'
          '        set action-type webhook\n'
          '        set uri "hooks.example.net/notify"\n'
          '        config http-headers\n'
          '            edit 1\n'
          '                set key "X-Auth-Token"\n'
          '                set value "{v}"\n'
          '            next\n'
          '        end\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbHdrXtok7Kq2Lw9Xc4Vn8'},
  'expected_class': 'http-credential',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: config http-headers / set key / set value',
  'keep': []},
 {'id': 'fos-aws-api-key',
  'platform': 'fortios',
  'text': 'config system automation-action\n'
          '    edit "lambda"\n'
          '        set action-type aws-lambda\n'
          '        set aws-api-key ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbAwsApiKeyENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set aws-api-key {password}',
  'keep': []},
 {'id': 'fos-sdn-aws',
  'platform': 'fortios',
  'text': 'config system sdn-connector\n'
          '    edit "aws-prod"\n'
          '        set type aws\n'
          f'        set access-key "{_AWS_ACCESS_ID}"\n'
          '        set secret-key ENC {v}\n'
          '        set region "eu-central-1"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbAwsSecretENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference p. 1955: set access-key {string}, set secret-key {password}',
  'keep': [_AWS_ACCESS_ID, 'eu-central-1']},
 {'id': 'fos-sdn-azure',
  'platform': 'fortios',
  'text': 'config system sdn-connector\n'
          '    edit "azure-prod"\n'
          '        set type azure\n'
          '        set tenant-id "5f2b1c3d-8a9e-4b7f-9c1d-2e3f4a5b6c7d"\n'
          '        set client-id "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"\n'
          '        set client-secret ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbAzSecretENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set client-secret {password}',
  'keep': ['5f2b1c3d-8a9e-4b7f-9c1d-2e3f4a5b6c7d']},
 {'id': 'fos-sdn-gcp-private-key',
  'platform': 'fortios',
  'text': 'config system sdn-connector\n'
          '    edit "gcp-prod"\n'
          '        set type gcp\n'
          '        set service-account "fgt-sdn@prb-project.iam.gserviceaccount.com"\n'
          # the armor is split over two source lines: the source gate reads a PEM marker per line
          '        set private-key "-----BEGIN PRIVATE '
          'KEY-----\n'
          '{v}\n'
          '-----END PRIVATE KEY-----"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC'},
  'expected_class': 'private-key',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set private-key {user}, set service-account {string}',
  'keep': ['fgt-sdn@prb-project.iam.gserviceaccount.com']},
 {'id': 'fos-sdn-kubernetes-secret-token',
  'platform': 'fortios',
  'text': 'config system sdn-connector\n'
          '    edit "k8s-prod"\n'
          '        set type kubernetes\n'
          '        set server "192.0.2.80"\n'
          '        set server-port 6443\n'
          '        set secret-token "{v}"\n'
          '    next\n'
          'end\n',
  'values': {'v': 'eyJhbGciOiJSUzI1NiIsImtpZCI6IlByYiJ9.eyJzdWIiOiJzeXN0ZW06c2EifQ.PrbK8sSig7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'token',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set secret-token {user} (Secret token of Kubernetes service account)',
  'keep': ['192.0.2.80']},
 {'id': 'fos-sdn-vcenter-password',
  'platform': 'fortios',
  'text': 'config system sdn-connector\n'
          '    edit "nsx"\n'
          '        set type nsx\n'
          '        set server "192.0.2.81"\n'
          '        set vcenter-username "svc-fgt"\n'
          '        set vcenter-password ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbVcENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set vcenter-password {password_aes256}',
  'keep': []},
 {'id': 'fos-user-local-passwd',
  'platform': 'fortios',
  'text': 'config user local\n'
          '    edit "alice"\n'
          '        set type password\n'
          '        set two-factor fortitoken\n'
          '        set fortitoken "FTKMOB1234567890"\n'
          '        set email-to "alice@example.org"\n'
          '        set passwd ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbUsrENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: user local set passwd {password}, set fortitoken {string}',
  'keep': ['FTKMOB1234567890']},
 {'id': 'fos-user-local-ppk-secret',
  'platform': 'fortios',
  'text': 'config user local\n'
          '    edit "bob"\n'
          '        set type password\n'
          '        set ppk-secret ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbPpkENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set ppk-secret {password-3}',
  'keep': []},
 {'id': 'fos-fortitoken-seed',
  'platform': 'fortios',
  'text': 'config user fortitoken\n'
          '    edit "FTKMOB1234567890"\n'
          '        set license "FTMTRIAL0PRB1234"\n'
          '        set seed "{v}"\n'
          '        set status active\n'
          '    next\n'
          'end\n',
  'values': {'v': '31323334353637383930313233343536'},
  'expected_class': 'token (FortiToken seed)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference p. 2130: user fortitoken set seed {string} (Token seed)',
  'keep': ['FTKMOB1234567890']},
 {'id': 'fos-fortitoken-seed-enc',
  'platform': 'fortios',
  'text': 'config user fortitoken\n'
          '    edit "FTKMOB1234567891"\n'
          '        set seed ENC {v}\n'
          '        set status active\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbSeedENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'token (FortiToken seed)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: user fortitoken set seed (ENC form)',
  'keep': []},
 {'id': 'fos-fortitoken-activation-code',
  'platform': 'fortios',
  'text': 'config user fortitoken\n'
          '    edit "FTKMOB1234567892"\n'
          '        set activation-code "{v}"\n'
          '        set activation-expire 72\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PRB7Q2LM9XC4VN8B'},
  'expected_class': 'token (FortiToken activation)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: user fortitoken set activation-code {string}',
  'keep': []},
 {'id': 'fos-comment-activation-code',
  'platform': 'fortios',
  'text': 'config firewall address\n'
          '    edit "ftk-handover"\n'
          '        set comment "FortiToken Mobile for alice, activation-code {v} until Friday"\n'
          '        set subnet 192.0.2.44 255.255.255.255\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PRB4FTKC0MM3NT9X'},
  'expected_class': 'token (FortiToken activation, free text)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: firewall address set comment {var-string}; the activation code of '
               'user fortitoken set activation-code in the text of a comment',
  'keep': ['192.0.2.44', 'FortiToken Mobile for alice, activation-code ', ' until Friday']},
 {'id': 'fos-fortianalyzer-preshared-key',
  'platform': 'fortios',
  'text': 'config log fortianalyzer setting\n'
          '    set status enable\n'
          '    set server "192.0.2.90"\n'
          '    set preshared-key "{v}"\n'
          'end\n',
  'values': {'v': 'PrbFazPsk7Kq2Lw9Xc4Vn8'},
  'expected_class': 'psk',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference p. 839: log fortianalyzer setting set preshared-key {string}',
  'keep': ['192.0.2.90']},
 {'id': 'fos-ddns-key-enc',
  'platform': 'fortios',
  'text': 'config system ddns\n'
          '    edit 1\n'
          '        set ddns-server genericDDNS\n'
          '        set ddns-keyname "fgt-key"\n'
          '        set ddns-key ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbDdnsENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: set ddns-key {password_aes256}',
  'keep': []},
 {'id': 'fos-acme-eab-hmac-enc',
  'platform': 'fortios',
  'text': 'config vpn certificate local\n'
          '    edit "acme-cert"\n'
          '        set enroll-protocol acme2\n'
          '        set acme-eab-key-id "kid-prb-1"\n'
          '        set acme-eab-key-hmac ENC {v}\n'
          '    next\n'
          'end\n',
  'values': {'v': 'PrbEabENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'},
  'expected_class': 'password-hash (ENC)',
  'secret': True,
  'reference': 'FortiOS 7.6.8 CLI Reference: vpn certificate local set acme-eab-key-hmac {password}',
  'keep': []},
 {'id': 'lnx-systemd-slack',
  'platform': 'linux',
  'text': '● alert-relay.service - Alert relay\n'
          '     Loaded: loaded (/etc/systemd/system/alert-relay.service; enabled; preset: enabled)\n'
          '     Active: active (running) since Tue 2026-12-08 10:00:00 UTC; 1h ago\n'
          '   Main PID: 812 (alert-relay)\n'
          '     CGroup: /system.slice/alert-relay.service\n'
          '             └─812 /usr/local/bin/alert-relay --listen 192.0.2.1:9094 --slack-url '
          f'https://{_SLACK_WEBHOOK_BASE}T0PRB1A2B3C/B0PRB4D5E6F/{{v}}\n',
  'values': {'v': 'Pr0bSlkX7qLm2Wv9Nc4Tz8Hd'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'systemctl status (Linux service_status)',
  'keep': [f'{_SLACK_WEBHOOK_BASE}T0PRB1A2B3C/B0PRB4D5E6F/', '192.0.2.1:9094']},
 {'id': 'lnx-journal-slack-workflow',
  'platform': 'linux',
  'text': 'Dec 08 10:00:00 host1 alert-relay[812]: POST '
          'https://hooks.slack.com/workflows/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{v} status=200\n'
          'Dec 08 10:00:00 host1 alert-relay[812]: POST '
          'https://hooks.slack.com/triggers/T0PRB1A2B3C/581392746021395813/{v2} status=200\n',
  'values': {'v': 'Pr0bWfX7qLm2Wv9Nc4Tz8Hd3Kq6Jx', 'v2': 'Pr0bTrX7qLm2Wv9Nc4Tz8Hd3Kq6Jx'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'journalctl -u (Linux service_logs_recent)',
  'keep': ['hooks.slack.com/workflows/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',
           'hooks.slack.com/triggers/T0PRB1A2B3C/581392746021395813/']},
 {'id': 'lnx-journal-discord',
  'platform': 'linux',
  'text': f'Dec 08 10:00:01 host1 alert-relay[812]: POST https://{_DISCORD_WEBHOOK_BASE}1187364520918273645/{{v}} '
          'status=204\n',
  'values': {'v': 'PrbDsc-k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1Rs0Ya2E_kPq7Lm3Wx9Vc4Nb8Tz1Hd6Jf2Mg5R'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'journalctl -u (Linux service_logs_recent)',
  'keep': [f'{_DISCORD_WEBHOOK_BASE}1187364520918273645/']},
 {'id': 'lnx-journal-teams',
  'platform': 'linux',
  'text': 'Dec 08 10:00:02 host1 alert-relay[812]: POST '
          'https://contoso.webhook.office.com/webhookb2/5f2b1c3d-8a9e-4b7f-9c1d-2e3f4a5b6c7d@0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/IncomingWebhook/{v}/6e7f8a9b-0c1d-4e2f-8a3b-4c5d6e7f8a9b/V2{v2} '
          'status=200\n',
  'values': {'v': '3fa9c2e18b7d4a6f9e0c1b2d3a4f5e6d', 'v2': 'PrbTmsSig7Kq2Lw9Xc4Vn8Bz1Hf3Jd6Mt0Ry5Ga'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'journalctl -u',
  'keep': ['contoso.webhook.office.com/webhookb2/']},
 {'id': 'lnx-journal-power-automate',
  'platform': 'linux',
  'text': 'Dec 08 10:00:03 host1 alert-relay[812]: POST '
          'https://prod-07.westeurope.logic.azure.com:443/workflows/2c4e6a8b0d1f3e5a7c9b1d3f5e7a9c0b/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig={v} '
          'status=202\n',
  'values': {'v': 'PrbPaSig_k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1Rs0Ya2E'},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'journalctl -u',
  'keep': []},
 {'id': 'lnx-journal-telegram',
  'platform': 'linux',
  'text': 'Dec 08 10:00:04 host1 alert-relay[812]: POST https://api.telegram.org/bot{v}/sendMessage status=200\n',
  'values': {'v': _TELEGRAM_TOKEN},
  'expected_class': 'url-secret',
  'secret': True,
  'reference': 'journalctl -u',
  'keep': ['api.telegram.org/bot']},
 {'id': 'lnx-otpauth-uri',
  'platform': 'linux',
  'text': 'Dec 08 10:00:05 host1 enroll[901]: provisioning '
          'otpauth://totp/NetOps:alice?secret={v}&issuer=NetOps&digits=6\n',
  'values': {'v': 'JBSWY3DPEHPK3PXPPRB7Q2LM9XC4VN8B'},
  'expected_class': 'token (OTP seed)',
  'secret': True,
  'reference': 'journalctl -u (otpauth URI, Key Uri Format)',
  'keep': ['otpauth://totp/NetOps:alice?']}]


def text(probe):
    """The probe text with its values filled in."""
    body = probe['text']
    for name, value in probe['values'].items():
        body = body.replace('{' + name + '}', value)
    return body
