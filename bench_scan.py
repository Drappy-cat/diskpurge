import time
from core.cleaner import JunkScanner, is_admin, WindowsSystemOptimizer, StorageAnalyzer

print("--- Testing Core Scanner + Safety & Usage Telemetry ---")
t0 = time.time()
s = JunkScanner()
r = s.scan_all(include_large_files=False)
dt = time.time() - t0

disk = r['disk_info']
print(f"Disk C Free: {disk['free_gb']} GB (Status: {disk['status']}, Admin: {is_admin()})")
print(f"Total Junk Detected: {r['total_junk_formatted']} in {r['total_junk_files']} files (Duration: {dt:.2f}s)")
print(f"Dormant (>30d) Junk: {r['total_dormant_formatted']}")
print("\nTop detected junk categories:")
for k, v in sorted(r['categories'].items(), key=lambda x: x[1]['total_bytes'], reverse=True)[:15]:
    print(f"  [{v['safety']:10s} | {v['usage_level']:10s}] {v['name'][:32]:32s} : {v['size_formatted']:>9s} (dormant: {v.get('dormant_formatted','0 B'):>8s})")

print("\n--- Testing Installed Software Telemetry ---")
sw = s.software_analyzer.scan_installed_software()
st = sw['stats']
print(f"Apps: {st['total_apps']} total ({st['apps_on_c']} on C:) | Frequent: {st['frequent_count']} | Safe to uninstall: {st['safe_uninstall_count']} ({st['reclaimable_c_formatted']})")

print("\n--- Testing Windows System Optimizer ---")
hiber = WindowsSystemOptimizer.get_hibernation_info()
print(f"Hibernation hiberfil.sys: {hiber['size_formatted']} (Enabled: {hiber['enabled']})")

print("\n--- Testing Storage Analyzer ---")
storage = StorageAnalyzer.analyze_c_drive()
for rf in storage['root_folders'][:5]:
    print(f"  [{rf['safety']:13s}] {rf['name']:28s}: {rf['size_formatted']:>10s} ({rf['percent_of_used']}%)")
