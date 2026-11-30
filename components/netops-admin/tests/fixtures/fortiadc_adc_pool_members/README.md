# FortiADC adc pool members captures

FortiADC-KVM 7.6.7 ran FortiADC-KVM 7.6.7 build0676. On 2026-11-18 the lab returned these answers to the read-only `show load-balance virtual-server [LAP_VS_CHAR]`, `show load-balance real-server`, `show load-balance pool [LAP_POOL_CHAR]` and `diagnose server-load-balance vs_stat vdom root vs <VS>` commands. `absent-vs.txt` records the diagnostic for a deliberately absent VS. The before and after files record changes made through the Admin preview, apply and undo flow in verification.

The `Anonymizer` from `components/netops-helper/tests/support/anonymize_fixture.py` mapped addresses to documentation ranges and checked the results for residual identifiers. Trailing whitespace was removed from the prompt and ordinary lines. Embedded pager bytes were kept. The lab's object names were replaced afterwards (NetOps 1.0.14, §19) consistently in these captures, in the related captures of `../fortiadc_767_0676` and `../fortiadc_adc_virtual_servers`, in the file names and in the test assertions, keeping each name's length and the sort order of the names (Admin reads and reports objects in name order): virtual servers `LAP_VS_ALF`, `LAP_VS_BRAVO`, `LAP_VS_CHAR`, pools `LAP_POOL_ALF`, `LAP_POOL_CHAR`, health checks `LAP_HC_ALF`, `LAP_HC_CHAR`, real servers `SRV1`, `SRV2`. Objects that the Admin test runs created themselves (`NETOPS_TEST_*`, `netops-*`) keep their names.

Derived in `test_fortiadc_member_pool_settings.py`: the pool listing of `pool-member-before.txt` (and of
`../fortiadc_767_0676/show_load-balance_pool_LAP_POOL_CHAR.txt`) with the pool setting `set health-check-ctrl enable`
replaced by `set health-check-ctrl disable`, the other value the FortiADC CLI takes for this setting; it stands for a
pool whose health check changed between the preview and the write.
