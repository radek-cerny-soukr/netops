# Fixtures captured on physical hardware (ExtremeXOS 33.7.1.6-patch1-11). Addresses are rewritten to documentation ranges (RFC 5737 / RFC 7042): private IPv4 -> 192.0.2.x, MAC -> 00:00:5e:00:53:xx, NTP pool host -> ntp.example.net, IPv6 all-ones mask -> 2001:db8:ffff::/128 form. Identities are generic: sysName, file names and device use the product line, sysLocation and the capturing account are neutral; serial numbers, SSH aliases and the SNMPv3 engine-id (from the documentation MAC) are placeholders.
# Keep capture details manual. Run python3 -B scripts/golden_meta.py --write to update lengths and hashes below.
GOLDEN_META = {'exos/33.7.1.6-patch1-11/X435-8P-4S/show-configuration/X435-8P-4S__normal-redacted-secrets': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                               'command': 'show '
                                                                                                          'configuration',
                                                                                               'device': 'X435-8P-4S',
                                                                                               'device_alias_ssh': 'x435-8p-4s',
                                                                                               'firmware': '33.7.1.6-patch1-11',
                                                                                               'length_bytes': 3633,
                                                                                               'model': 'X435-8P-4S',
                                                                                               'more_paging_observed': False,
                                                                                               'note': 'account '
                                                                                                       'and '
                                                                                                       'sshd2 '
                                                                                                       'lines '
                                                                                                       '(password '
                                                                                                       'hashes, '
                                                                                                       'public '
                                                                                                       'SSH '
                                                                                                       'keys) '
                                                                                                       'removed '
                                                                                                       'before '
                                                                                                       'storing.',
                                                                                               'serial': '0000Z-00001',
                                                                                               'sha256': '887938c4b160bbce4481ab7d0760b007cee8beec84aaf10c94b7fe70fa28027a',
                                                                                               'variant': 'normal-redacted-secrets'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-ports-key-information-detail/X435-8P-4S__normal-no-display-string': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                                               'command': 'show '
                                                                                                                          'ports '
                                                                                                                          '1 '
                                                                                                                          'information '
                                                                                                                          'detail',
                                                                                                               'device': 'X435-8P-4S',
                                                                                                               'device_alias_ssh': 'x435-8p-4s',
                                                                                                               'firmware': '33.7.1.6-patch1-11',
                                                                                                               'length_bytes': 2033,
                                                                                                               'model': 'X435-8P-4S',
                                                                                                               'more_paging_observed': False,
                                                                                                               'note': '',
                                                                                                               'serial': '0000Z-00001',
                                                                                                               'sha256': '0e305cd34c086b8fe50101e61c9076bc17458fc344c3d8ad7430f65aeebba8f8',
                                                                                                               'variant': 'normal-no-display-string'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-ports-key-vlan/X435-8P-4S__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                               'command': 'show '
                                                                                          'ports 1 '
                                                                                          'vlan',
                                                                               'device': 'X435-8P-4S',
                                                                               'device_alias_ssh': 'x435-8p-4s',
                                                                               'firmware': '33.7.1.6-patch1-11',
                                                                               'length_bytes': 159,
                                                                               'model': 'X435-8P-4S',
                                                                               'more_paging_observed': False,
                                                                               'note': '',
                                                                               'serial': '0000Z-00001',
                                                                               'sha256': 'd678f7e628d3c966c8f31c68f22958353f1693aa71b3d7865908da278feb4ec9',
                                                                               'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-ports-no-refresh/X435-8P-4S__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                 'command': 'show '
                                                                                            'ports '
                                                                                            'no-refresh',
                                                                                 'device': 'X435-8P-4S',
                                                                                 'device_alias_ssh': 'x435-8p-4s',
                                                                                 'firmware': '33.7.1.6-patch1-11',
                                                                                 'length_bytes': 1712,
                                                                                 'model': 'X435-8P-4S',
                                                                                 'more_paging_observed': False,
                                                                                 'note': '',
                                                                                 'serial': '0000Z-00001',
                                                                                 'sha256': 'a341b2d8c2d8b97a7a46264bc2699dac22f38d0f627b4702e246fe9f6bbab297',
                                                                                 'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-session/X435-8P-4S__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                        'command': 'show session',
                                                                        'device': 'X435-8P-4S',
                                                                        'device_alias_ssh': 'x435-8p-4s',
                                                                        'firmware': '33.7.1.6-patch1-11',
                                                                        'length_bytes': 329,
                                                                        'model': 'X435-8P-4S',
                                                                        'more_paging_observed': False,
                                                                        'note': '',
                                                                        'serial': '0000Z-00001',
                                                                        'sha256': 'd926f1ca96d974497f8b8f3706601715d1336182aaf1211a06e62f417aa977cd',
                                                                        'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-switch/X435-8P-4S__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                       'command': 'show switch',
                                                                       'device': 'X435-8P-4S',
                                                                       'device_alias_ssh': 'x435-8p-4s',
                                                                       'firmware': '33.7.1.6-patch1-11',
                                                                       'length_bytes': 1193,
                                                                       'model': 'X435-8P-4S',
                                                                       'more_paging_observed': False,
                                                                       'note': '',
                                                                       'serial': '0000Z-00001',
                                                                       'sha256': '717aa7cb30de06a36c79b58fe25d8e04fd1eb59e682a651ed70a22d6b97279cb',
                                                                       'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-upm-profile-name/X435-8P-4S__rejected-plain-name': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                              'command': 'show '
                                                                                                         'upm '
                                                                                                         'profile '
                                                                                                         'nosuchprofile',
                                                                                              'device': 'X435-8P-4S',
                                                                                              'device_alias_ssh': 'x435-8p-4s',
                                                                                              'firmware': '33.7.1.6-patch1-11',
                                                                                              'length_bytes': 87,
                                                                                              'model': 'X435-8P-4S',
                                                                                              'more_paging_observed': False,
                                                                                              'note': 'EXOS '
                                                                                                      'rejects '
                                                                                                      'even '
                                                                                                      'a '
                                                                                                      'syntactically '
                                                                                                      'valid '
                                                                                                      'profile '
                                                                                                      'name '
                                                                                                      'when '
                                                                                                      'the '
                                                                                                      'switch '
                                                                                                      'has '
                                                                                                      'no '
                                                                                                      'UPM '
                                                                                                      'profile; '
                                                                                                      'the '
                                                                                                      'capture '
                                                                                                      'was '
                                                                                                      'read-only '
                                                                                                      '(no '
                                                                                                      "'create "
                                                                                                      'upm '
                                                                                                      "profile'), "
                                                                                                      'so '
                                                                                                      'the '
                                                                                                      'successful '
                                                                                                      'branch '
                                                                                                      'was '
                                                                                                      'not '
                                                                                                      'captured.',
                                                                                              'serial': '0000Z-00001',
                                                                                              'sha256': '874b92110434545cdb4e59660a60ed98261d4f4106c824e11ffffcaabbb246df',
                                                                                              'variant': 'rejected-plain-name'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-upm-profile-name/X435-8P-4S__rejected-safeguard-shaped-name': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                                         'command': 'show '
                                                                                                                    'upm '
                                                                                                                    'profile '
                                                                                                                    'netopsabcdefp',
                                                                                                         'device': 'X435-8P-4S',
                                                                                                         'device_alias_ssh': 'x435-8p-4s',
                                                                                                         'firmware': '33.7.1.6-patch1-11',
                                                                                                         'length_bytes': 87,
                                                                                                         'model': 'X435-8P-4S',
                                                                                                         'more_paging_observed': False,
                                                                                                         'note': 'same '
                                                                                                                 'as '
                                                                                                                 'above, '
                                                                                                                 'with '
                                                                                                                 'a '
                                                                                                                 'name '
                                                                                                                 'shaped '
                                                                                                                 'like '
                                                                                                                 'the '
                                                                                                                 'safeguard '
                                                                                                                 'profile '
                                                                                                                 'netopsXXXXXXp.',
                                                                                                         'serial': '0000Z-00001',
                                                                                                         'sha256': '2f25b9266486a4f69a6c5a92bf8e241961533d9151ca8d8ba863ff01efa4df93',
                                                                                                         'variant': 'rejected-safeguard-shaped-name'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-upm-profile/X435-8P-4S__empty': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                           'command': 'show upm '
                                                                                      'profile',
                                                                           'device': 'X435-8P-4S',
                                                                           'device_alias_ssh': 'x435-8p-4s',
                                                                           'firmware': '33.7.1.6-patch1-11',
                                                                           'length_bytes': 495,
                                                                           'model': 'X435-8P-4S',
                                                                           'more_paging_observed': False,
                                                                           'note': '',
                                                                           'serial': '0000Z-00001',
                                                                           'sha256': '2019a18a5bc76d1552d24e00093f1129054ea8762f95b65bc8f0bc8a78b25251',
                                                                           'variant': 'empty'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-upm-timers/X435-8P-4S__empty': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                          'command': 'show upm '
                                                                                     'timers',
                                                                          'device': 'X435-8P-4S',
                                                                          'device_alias_ssh': 'x435-8p-4s',
                                                                          'firmware': '33.7.1.6-patch1-11',
                                                                          'length_bytes': 605,
                                                                          'model': 'X435-8P-4S',
                                                                          'more_paging_observed': False,
                                                                          'note': '',
                                                                          'serial': '0000Z-00001',
                                                                          'sha256': '78e6e9674be37e68ba8cb8313c2687b08db87ea377ee64c6c5d1ab2dc1598510',
                                                                          'variant': 'empty'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-version/X435-8P-4S__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                        'command': 'show version',
                                                                        'device': 'X435-8P-4S',
                                                                        'device_alias_ssh': 'x435-8p-4s',
                                                                        'firmware': '33.7.1.6-patch1-11',
                                                                        'length_bytes': 407,
                                                                        'model': 'X435-8P-4S',
                                                                        'more_paging_observed': False,
                                                                        'note': '',
                                                                        'serial': '0000Z-00001',
                                                                        'sha256': '943b38fd1f485ccf27eb4155d9acb75b605f92282598fa3ae780c32057b453c4',
                                                                        'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-vlan-key/X435-8P-4S__absent-alpha': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                               'command': 'show '
                                                                                          'vlan '
                                                                                          'NoSuchVlan',
                                                                               'device': 'X435-8P-4S',
                                                                               'device_alias_ssh': 'x435-8p-4s',
                                                                               'firmware': '33.7.1.6-patch1-11',
                                                                               'length_bytes': 136,
                                                                               'model': 'X435-8P-4S',
                                                                               'more_paging_observed': False,
                                                                               'note': '',
                                                                               'serial': '0000Z-00001',
                                                                               'sha256': '3ff399c8ba81c84868d3f48694395dd84a5c09470825867a3f356f4313d156e1',
                                                                               'variant': 'absent-alpha'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-vlan-key/X435-8P-4S__absent-numeric': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                 'command': 'show '
                                                                                            'vlan '
                                                                                            '9999',
                                                                                 'device': 'X435-8P-4S',
                                                                                 'device_alias_ssh': 'x435-8p-4s',
                                                                                 'firmware': '33.7.1.6-patch1-11',
                                                                                 'length_bytes': 128,
                                                                                 'model': 'X435-8P-4S',
                                                                                 'more_paging_observed': False,
                                                                                 'note': 'captured '
                                                                                         'on the '
                                                                                         'X435-8P-4S '
                                                                                         'only; '
                                                                                         'the '
                                                                                         'error '
                                                                                         'message '
                                                                                         'is '
                                                                                         'generic '
                                                                                         'to '
                                                                                         'firmware '
                                                                                         '33.7.1.6-patch1-11 '
                                                                                         'and '
                                                                                         'applies '
                                                                                         'to the '
                                                                                         'X440-G2-12p-10G4 '
                                                                                         'on the '
                                                                                         'same '
                                                                                         'firmware.',
                                                                                 'serial': '0000Z-00001',
                                                                                 'sha256': '7cffbc2899f3f9ba9d4d6b0d838d48a250b09053e26f1ba86a31dea197b7a85d',
                                                                                 'variant': 'absent-numeric'},
 'exos/33.7.1.6-patch1-11/X435-8P-4S/show-vlan-key/X435-8P-4S__normal-existing': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                  'command': 'show '
                                                                                             'vlan '
                                                                                             'Default',
                                                                                  'device': 'X435-8P-4S',
                                                                                  'device_alias_ssh': 'x435-8p-4s',
                                                                                  'firmware': '33.7.1.6-patch1-11',
                                                                                  'length_bytes': 1975,
                                                                                  'model': 'X435-8P-4S',
                                                                                  'more_paging_observed': False,
                                                                                  'note': '',
                                                                                  'serial': '0000Z-00001',
                                                                                  'sha256': '9f01c4a230e3726c56d72f87a561fd0145a91b63207035d4a17cc1704bcc0941',
                                                                                  'variant': 'normal-existing'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-configuration/X440-G2-12p-10G4__normal-redacted-secrets': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                                          'command': 'show '
                                                                                                                     'configuration',
                                                                                                          'device': 'X440-G2-12p-10G4',
                                                                                                          'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                                          'firmware': '33.7.1.6-patch1-11',
                                                                                                          'length_bytes': 4633,
                                                                                                          'model': 'X440G2-12p-10G4',
                                                                                                          'more_paging_observed': False,
                                                                                                          'note': 'account '
                                                                                                                  'and '
                                                                                                                  'sshd2 '
                                                                                                                  'lines '
                                                                                                                  '(password '
                                                                                                                  'hashes, '
                                                                                                                  'public '
                                                                                                                  'SSH '
                                                                                                                  'keys) '
                                                                                                                  'removed '
                                                                                                                  'before '
                                                                                                                  'storing.',
                                                                                                          'serial': '0000Z-00002',
                                                                                                          'sha256': 'ed2c4be9dc16b94983bcbb80016dd1b19016af52a4d4c99eee1b59f4f310c8ce',
                                                                                                          'variant': 'normal-redacted-secrets'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-ports-key-information-detail/X440-G2-12p-10G4__normal-no-display-string': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                                                          'command': 'show '
                                                                                                                                     'ports '
                                                                                                                                     '1 '
                                                                                                                                     'information '
                                                                                                                                     'detail',
                                                                                                                          'device': 'X440-G2-12p-10G4',
                                                                                                                          'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                                                          'firmware': '33.7.1.6-patch1-11',
                                                                                                                          'length_bytes': 2262,
                                                                                                                          'model': 'X440G2-12p-10G4',
                                                                                                                          'more_paging_observed': False,
                                                                                                                          'note': '',
                                                                                                                          'serial': '0000Z-00002',
                                                                                                                          'sha256': 'b716ff19ef24364a39de515b08e6f033327c4737798a414e5e2ae171e37b89c5',
                                                                                                                          'variant': 'normal-no-display-string'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-ports-key-vlan/X440-G2-12p-10G4__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                          'command': 'show '
                                                                                                     'ports '
                                                                                                     '1 '
                                                                                                     'vlan',
                                                                                          'device': 'X440-G2-12p-10G4',
                                                                                          'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                          'firmware': '33.7.1.6-patch1-11',
                                                                                          'length_bytes': 159,
                                                                                          'model': 'X440G2-12p-10G4',
                                                                                          'more_paging_observed': False,
                                                                                          'note': '',
                                                                                          'serial': '0000Z-00002',
                                                                                          'sha256': 'd678f7e628d3c966c8f31c68f22958353f1693aa71b3d7865908da278feb4ec9',
                                                                                          'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-ports-no-refresh/X440-G2-12p-10G4__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                            'command': 'show '
                                                                                                       'ports '
                                                                                                       'no-refresh',
                                                                                            'device': 'X440-G2-12p-10G4',
                                                                                            'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                            'firmware': '33.7.1.6-patch1-11',
                                                                                            'length_bytes': 2068,
                                                                                            'model': 'X440G2-12p-10G4',
                                                                                            'more_paging_observed': False,
                                                                                            'note': '',
                                                                                            'serial': '0000Z-00002',
                                                                                            'sha256': '765dbbdc376ca7fdb05f798f98437f1206d82edb34204b18d5149f8a23aefb2b',
                                                                                            'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-session/X440-G2-12p-10G4__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                   'command': 'show '
                                                                                              'session',
                                                                                   'device': 'X440-G2-12p-10G4',
                                                                                   'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                   'firmware': '33.7.1.6-patch1-11',
                                                                                   'length_bytes': 329,
                                                                                   'model': 'X440G2-12p-10G4',
                                                                                   'more_paging_observed': False,
                                                                                   'note': '',
                                                                                   'serial': '0000Z-00002',
                                                                                   'sha256': '67eac60c064c8e7cb03d24f5cb143786a30a2cd6262cb233877dc8907656fc09',
                                                                                   'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-switch/X440-G2-12p-10G4__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                  'command': 'show '
                                                                                             'switch',
                                                                                  'device': 'X440-G2-12p-10G4',
                                                                                  'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                  'firmware': '33.7.1.6-patch1-11',
                                                                                  'length_bytes': 1168,
                                                                                  'model': 'X440G2-12p-10G4',
                                                                                  'more_paging_observed': False,
                                                                                  'note': '',
                                                                                  'serial': '0000Z-00002',
                                                                                  'sha256': 'dd73ff3c896d53302ad0cf7512f4872fb95544e2b164dabd6b71b661c61357fd',
                                                                                  'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-upm-profile-name/X440-G2-12p-10G4__rejected-safeguard-shaped-name': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                                                    'command': 'show '
                                                                                                                               'upm '
                                                                                                                               'profile '
                                                                                                                               'netopsabcdefp',
                                                                                                                    'device': 'X440-G2-12p-10G4',
                                                                                                                    'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                                                    'firmware': '33.7.1.6-patch1-11',
                                                                                                                    'length_bytes': 87,
                                                                                                                    'model': 'X440G2-12p-10G4',
                                                                                                                    'more_paging_observed': False,
                                                                                                                    'note': 'same '
                                                                                                                            'as '
                                                                                                                            'on '
                                                                                                                            'the '
                                                                                                                            'X435-8P-4S '
                                                                                                                            '- '
                                                                                                                            'same '
                                                                                                                            'firmware.',
                                                                                                                    'serial': '0000Z-00002',
                                                                                                                    'sha256': '2f25b9266486a4f69a6c5a92bf8e241961533d9151ca8d8ba863ff01efa4df93',
                                                                                                                    'variant': 'rejected-safeguard-shaped-name'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-upm-profile/X440-G2-12p-10G4__empty': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                      'command': 'show '
                                                                                                 'upm '
                                                                                                 'profile',
                                                                                      'device': 'X440-G2-12p-10G4',
                                                                                      'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                      'firmware': '33.7.1.6-patch1-11',
                                                                                      'length_bytes': 570,
                                                                                      'model': 'X440G2-12p-10G4',
                                                                                      'more_paging_observed': False,
                                                                                      'note': '',
                                                                                      'serial': '0000Z-00002',
                                                                                      'sha256': '419b80e6b88f313bb72750f090aa6bff5a65d659080b912ab1c19cf7f2df7370',
                                                                                      'variant': 'empty'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-upm-timers/X440-G2-12p-10G4__empty': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                     'command': 'show '
                                                                                                'upm '
                                                                                                'timers',
                                                                                     'device': 'X440-G2-12p-10G4',
                                                                                     'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                     'firmware': '33.7.1.6-patch1-11',
                                                                                     'length_bytes': 605,
                                                                                     'model': 'X440G2-12p-10G4',
                                                                                     'more_paging_observed': False,
                                                                                     'note': '',
                                                                                     'serial': '0000Z-00002',
                                                                                     'sha256': '78e6e9674be37e68ba8cb8313c2687b08db87ea377ee64c6c5d1ab2dc1598510',
                                                                                     'variant': 'empty'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-version/X440-G2-12p-10G4__normal': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                   'command': 'show '
                                                                                              'version',
                                                                                   'device': 'X440-G2-12p-10G4',
                                                                                   'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                   'firmware': '33.7.1.6-patch1-11',
                                                                                   'length_bytes': 462,
                                                                                   'model': 'X440G2-12p-10G4',
                                                                                   'more_paging_observed': False,
                                                                                   'note': '',
                                                                                   'serial': '0000Z-00002',
                                                                                   'sha256': 'c0413d6837d886dff4089f1d93aa8123ee457a7be15c10d178e6f3436462fcbc',
                                                                                   'variant': 'normal'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-vlan-key/X440-G2-12p-10G4__absent-alpha': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                          'command': 'show '
                                                                                                     'vlan '
                                                                                                     'NoSuchVlan',
                                                                                          'device': 'X440-G2-12p-10G4',
                                                                                          'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                          'firmware': '33.7.1.6-patch1-11',
                                                                                          'length_bytes': 136,
                                                                                          'model': 'X440G2-12p-10G4',
                                                                                          'more_paging_observed': False,
                                                                                          'note': '',
                                                                                          'serial': '0000Z-00002',
                                                                                          'sha256': '3ff399c8ba81c84868d3f48694395dd84a5c09470825867a3f356f4313d156e1',
                                                                                          'variant': 'absent-alpha'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-vlan-key/X440-G2-12p-10G4__normal-existing': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                             'command': 'show '
                                                                                                        'vlan '
                                                                                                        'Default',
                                                                                             'device': 'X440-G2-12p-10G4',
                                                                                             'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                             'firmware': '33.7.1.6-patch1-11',
                                                                                             'length_bytes': 2022,
                                                                                             'model': 'X440G2-12p-10G4',
                                                                                             'more_paging_observed': False,
                                                                                             'note': '',
                                                                                             'serial': '0000Z-00002',
                                                                                             'sha256': '7cb40583fef2224689477fbbabe8f3452376f95e3bed8875ae8d38e8b7351fbd',
                                                                                             'variant': 'normal-existing'},
 'exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-vlan-key/X440-G2-12p-10G4__normal-existing-zero-active-ports': {'captured_utc': '2026-10-13T11:06:15Z',
                                                                                                               'command': 'show '
                                                                                                                          'vlan '
                                                                                                                          'Mgmt',
                                                                                                               'device': 'X440-G2-12p-10G4',
                                                                                                               'device_alias_ssh': 'x440-g2-12p-10g4',
                                                                                                               'firmware': '33.7.1.6-patch1-11',
                                                                                                               'length_bytes': 820,
                                                                                                               'model': 'X440G2-12p-10G4',
                                                                                                               'more_paging_observed': False,
                                                                                                               'note': 'VLAN '
                                                                                                                       'Mgmt '
                                                                                                                       'has '
                                                                                                                       '0 '
                                                                                                                       'active '
                                                                                                                       'ports '
                                                                                                                       '- '
                                                                                                                       'the '
                                                                                                                       'Ports '
                                                                                                                       'section '
                                                                                                                       'differs '
                                                                                                                       'from '
                                                                                                                       'the '
                                                                                                                       'one '
                                                                                                                       'of '
                                                                                                                       'Default.',
                                                                                                               'serial': '0000Z-00002',
                                                                                                               'sha256': '548a8f70988336a744fbc4145f1925508d3aa186b0290e9ac2278fa364efc1c9',
                                                                                                               'variant': 'normal-existing-zero-active-ports'}}


# Fabric Engine 9.3.1.0 ACLI projections and derived examples (see fabric_engine_exec/PROVENANCE.md).
FABRIC_ENGINE_GOLDEN_META = {
    "software-armed.txt": ("show software", 173, "83b8c845257c372ef2e3812b16b90fcfd233e392ed3d80622de324b0140ad9df"),
    "software-idle.txt": ("show software", 132, "8be6054f45532c18ad9b664364bf612277ebe8abb1e87035f9d5aa7397e0b5f6"),
    "canceled.txt": ("reset -cancel", 39, "e2545191dc32c3c30a2c205cb477fc885ff01e48bbd6ce30c7ed195b0702f969"),
    "boot-choice-live.txt": ("show boot config choice", 332, "9194da27f64942725643876ebee853a7fcd2cb7d997ad51d8684e77703551e29"),
    "boot-choice.txt": ("show boot config choice", 107, "47ae2b13ae8d07c93cfe40e3e32490ba6bed06bc55d25740e46403745e2a0050"),
    "boot-flags.txt": ("show boot config flags | include enhancedsecure", 32, "a4727fc454aaddf4e87347b65f0a3becdb1fc8131073f425e1bfd732d0c3baf2"),
    "refused.txt": ("invalid input", 40, "fbba2e85b121256f1b87042c4636f77b47e0f51de4e8dbdc8b4d46640e5a7c26"),
    "replaced.txt": ("reset -in 1", 38, "c6852188959956f6e012dd00ba161a47589b483b88a9c73d90c7f343ae7c7508"),
    "running-changed-derived.txt": ("show running-config | no-more", 144, "6354f13a249f132150fe4f000e072ac3dbbba0044404a082e4baed4a67b438cc"),
    "running-derived.txt": ("show running-config | no-more", 89, "4e59cf6e55f032d49f86bfe39deb38346dff93fb70fadc809bd67260e6081721"),
    "software-remaining.txt": ("show software", 161, "8a9c5d3828afe490d96753b179d52c2fe8ef11e3593370d8535f5443d96fb212"),
    "software-replaced.txt": ("show software", 174, "4982ac6462d1b86a820c4f0d246aef01325c0eefcb4114595dc2ba68a0da4a01"),
    "startup-derived.txt": ("more /intflash/config.cfg", 109, "209651034ae7bbd9e71bc52df4b4e67c76c535b462ac46cdb2c3aa0ec32191cb"),
    "sys-info.txt": ("show sys-info | include SysDescr", 47, "3c112ad31fd05f8c5677b37a7b13a55926cfac5af074d5e3bce13bad2b84e976"),
    "uptime-live.txt": ("show sys-info | include UpTime", 257, "ec911cbc41e7776190d679e67f2e67920b30b0af158e047f2857feb3278c6287"),
    "uptime-before.txt": ("show sys-info | include UpTime", 34, "8af3569e319f7ddcfc4f2740654114e17133b69df32f3b643697127c303d71b4"),
    "uptime-after.txt": ("show sys-info | include UpTime", 34, "20cce8ed8c937ee7fa5c7386d2e2904ab60933329f1b6e325249264aa1d0b29d"),
}
