/**
 * DiskPurge C: Advanced v3.0 - Interactive Frontend Logic
 * Smart multi-tier safety classification, usage frequency telemetry,
 * installed software analysis, and selective cleaning controls.
 */

const state = {
    disk: null,
    recycleBin: null,
    isAdmin: false,
    categories: {},
    safetyBreakdown: null,
    usageBreakdown: null,
    selectedPaths: new Set(),
    selectedBytes: 0,
    activeView: 'junk_cleaner',
    activeCategoryTab: 'all',
    searchQuery: '',
    safetyFilter: 'all', // 'all', 'very_safe', 'safe', 'caution'
    usageFilter: 'all',  // 'all', 'dormant', 'frequent', 'occasional', 'rare', 'unused'
    sortBy: 'size_desc', // 'size_desc', 'size_asc', 'safety_desc', 'usage_asc', 'usage_desc', 'date_desc', 'date_asc', 'name_asc', 'count_desc'
    minSizeFilterMb: 0,
    categorySortOverrides: {},
    expandedCategories: new Set(),
    isScanning: false,

    // Large Files state
    largeFiles: [],
    largeSelectedPaths: new Set(),

    // Duplicate Finder state
    duplicateGroups: [],
    duplicateSelectedPaths: new Set(),
    duplicatesLoaded: false,

    // Software Analyzer & Startup state
    softwareItems: [],
    softwareStats: null,
    softwareLoaded: false,
    softwareSubTab: 'installed',
    startupItems: [],
    startupStats: null,
    startupLoaded: false,

    // Dependencies & Storage & Multi-Drive & History state
    dependencies: [],
    storageData: null,
    activeDrive: 'C:',
    availableDrives: [],
    historyData: null,
    historyLoaded: false,

    // Pending modal action target: 'junk' | 'large' | 'single_large'
    pendingCleanTarget: 'junk',
    pendingSingleItem: null,
};

const CATEGORY_ICONS = {
    'user_temp': '⚡',
    'windows_temp': '🪟',
    'directx_cache': '🎮',
    'thumbcache': '🖼️',
    'chrome_cache': '🌐',
    'edge_cache': '🧭',
    'brave_cache': '🦁',
    'firefox_cache': '🦊',
    'opera_cache': '🔴',
    'npm_cache': '📦',
    'pip_cache': '🐍',
    'gradle_cache': '☕',
    'vscode_cache': '💻',
    'antigravity_cache': '🚀',
    'go_build_cache': '🐹',
    'playwright_cache': '🎭',
    'rust_cargo_cache': '🦀',
    'nuget_cache': '💎',
    'yarn_cache': '🧶',
    'pnpm_cache': '⚡',
    'jetbrains_cache': '🧠',
    'android_cache': '🤖',
    'windows_update_download': '🔄',
    'delivery_optimization': '📡',
    'crash_dumps': '💥',
    'windows_logs': '📜',
    'nvidia_installer_cache': '🟩',
    'windows_upgrade_cache': '🪟',
    'spotify_cache': '🎵',
    'discord_cache': '💬',
    'telegram_cache': '✈️',
    'whatsapp_cache': '🟢',
    'canva_cache': '🎨',
    'figma_cache': '📐',
    'zoom_cache': '📹',
    'tiktok_cache': '📱',
    'steam_cache': '🕹️',
    'recycle_bin': '🗑️',
    'large_files': '🐘',
    'other': '📁'
};

const CATEGORY_GROUPS = {
    'user_temp': 'temp',
    'windows_temp': 'temp',
    'directx_cache': 'temp',
    'thumbcache': 'temp',
    'recycle_bin': 'temp',

    'npm_cache': 'dev',
    'pip_cache': 'dev',
    'gradle_cache': 'dev',
    'vscode_cache': 'dev',
    'antigravity_cache': 'dev',
    'go_build_cache': 'dev',
    'playwright_cache': 'dev',
    'rust_cargo_cache': 'dev',
    'nuget_cache': 'dev',
    'yarn_cache': 'dev',
    'pnpm_cache': 'dev',
    'jetbrains_cache': 'dev',
    'android_cache': 'dev',

    'chrome_cache': 'browser',
    'edge_cache': 'browser',
    'brave_cache': 'browser',
    'firefox_cache': 'browser',
    'opera_cache': 'browser',

    'spotify_cache': 'app',
    'discord_cache': 'app',
    'telegram_cache': 'app',
    'whatsapp_cache': 'app',
    'canva_cache': 'app',
    'figma_cache': 'app',
    'zoom_cache': 'app',
    'tiktok_cache': 'app',
    'steam_cache': 'app',

    'windows_update_download': 'system',
    'delivery_optimization': 'system',
    'crash_dumps': 'system',
    'windows_logs': 'system',
    'nvidia_installer_cache': 'system',
    'windows_upgrade_cache': 'system',
    'large_files': 'large_files'
};

document.addEventListener('DOMContentLoaded', () => {
    initEventListeners();
    fetchDiskStatus();
});

function initEventListeners() {
    // Navigation Mode Tabs
    document.querySelectorAll('.nav-mode-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            switchView(btn.getAttribute('data-view'));
        });
    });

    // Scan & Recycle Bin
    document.getElementById('btn-scan-main').addEventListener('click', () => runScan());
    document.getElementById('btn-scan-empty').addEventListener('click', () => runScan());
    document.getElementById('btn-empty-recycle').addEventListener('click', () => emptyRecycleBin());
    document.getElementById('btn-quick-empty-rb').addEventListener('click', () => emptyRecycleBin());
    document.getElementById('btn-elevate-admin').addEventListener('click', () => elevateToAdmin());
    document.getElementById('btn-refresh-status').addEventListener('click', () => fetchDiskStatus(true));

    // Category Tabs
    const catTabs = document.querySelectorAll('.cat-tab');
    catTabs.forEach(tab => {
        tab.addEventListener('click', () => {
            catTabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            state.activeCategoryTab = tab.getAttribute('data-cat');
            renderCategories();
        });
    });

    // Search Box
    document.getElementById('filter-search-input').addEventListener('input', (e) => {
        state.searchQuery = e.target.value.toLowerCase().trim();
        renderCategories();
    });

    // Safety & Usage Filters (View 1)
    document.getElementById('select-safety-filter').addEventListener('change', (e) => {
        state.safetyFilter = e.target.value;
        syncIntelStripHighlight();
        renderCategories();
    });

    document.getElementById('select-usage-filter').addEventListener('change', (e) => {
        state.usageFilter = e.target.value;
        syncIntelStripHighlight();
        renderCategories();
    });

    // Sorting & Min Size Filter (View 1)
    document.getElementById('select-sort-by').addEventListener('change', (e) => {
        state.sortBy = e.target.value;
        renderCategories();
        showToast(`Diurutkan: ${e.target.options[e.target.selectedIndex].text}`, 'info');
    });

    document.getElementById('select-min-size').addEventListener('change', (e) => {
        state.minSizeFilterMb = parseFloat(e.target.value) || 0;
        renderCategories();
    });

    // Smart Selective Check Dropdown
    const checkSizeSelect = document.getElementById('select-check-by-size');
    checkSizeSelect.addEventListener('change', (e) => {
        const val = e.target.value;
        if (val) {
            handleSmartSelect(val);
            setTimeout(() => { checkSizeSelect.value = ''; }, 250);
        }
    });

    document.getElementById('btn-select-all').addEventListener('click', () => selectAllVisibleItems(true));
    document.getElementById('btn-deselect-all').addEventListener('click', () => selectAllVisibleItems(false));
    document.getElementById('btn-clean-selected').addEventListener('click', () => openConfirmModal('junk'));

    // Modal Events
    document.getElementById('btn-modal-close').addEventListener('click', () => closeConfirmModal());
    document.getElementById('btn-modal-cancel').addEventListener('click', () => closeConfirmModal());
    document.getElementById('btn-modal-confirm').addEventListener('click', () => executeClean());
    document.getElementById('modal-dry-run-chk').addEventListener('change', () => updateModalConfirmLabel());
    document.querySelectorAll('input[name="modal-delete-mode"]').forEach(r => {
        r.addEventListener('change', () => updateModalConfirmLabel());
    });
    document.getElementById('btn-dismiss-results').addEventListener('click', () => {
        document.getElementById('results-banner').classList.add('hidden');
    });

    // Software Analyzer & Startup Events
    document.getElementById('btn-scan-software').addEventListener('click', () => fetchSoftwareAnalysis(true));
    document.getElementById('btn-open-win-apps').addEventListener('click', () => openWindowsAppsSettings());
    document.getElementById('btn-scan-startup').addEventListener('click', () => fetchStartupAnalysis(true));
    document.getElementById('btn-open-win-startup').addEventListener('click', () => openWindowsStartupSettings());
    document.getElementById('sw-search-input').addEventListener('input', () => renderSoftwareTable());
    document.getElementById('sw-filter-drive').addEventListener('change', () => renderSoftwareTable());
    document.getElementById('sw-filter-source').addEventListener('change', () => renderSoftwareTable());
    document.getElementById('sw-filter-safety').addEventListener('change', () => renderSoftwareTable());
    document.getElementById('sw-filter-usage').addEventListener('change', () => renderSoftwareTable());
    document.getElementById('sw-sort-by').addEventListener('change', () => renderSoftwareTable());
    document.getElementById('startup-search-input').addEventListener('input', () => renderStartupTable());
    document.getElementById('startup-filter-status').addEventListener('change', () => renderStartupTable());
    document.getElementById('startup-filter-safety').addEventListener('change', () => renderStartupTable());
    document.getElementById('startup-sort-by').addEventListener('change', () => renderStartupTable());

    // Large Files Events
    document.getElementById('btn-filter-large').addEventListener('click', () => fetchLargeFiles());
    document.getElementById('select-large-safety').addEventListener('change', () => fetchLargeFiles());
    document.getElementById('select-large-usage').addEventListener('change', () => fetchLargeFiles());
    document.getElementById('select-large-sort').addEventListener('change', () => renderLargeFilesTable());
    document.getElementById('btn-large-select-safe').addEventListener('click', () => selectSafeLargeFiles());
    document.getElementById('btn-large-delete-selected').addEventListener('click', () => openConfirmModal('large'));

    // Duplicate File Finder Events
    document.getElementById('btn-scan-duplicates').addEventListener('click', () => fetchDuplicates(true));
    document.getElementById('btn-dup-select-copies').addEventListener('click', () => selectDuplicateCopiesOnly());
    document.getElementById('btn-dup-delete-selected').addEventListener('click', () => openConfirmModal('duplicates'));

    // Other Views Events
    document.getElementById('btn-refresh-storage').addEventListener('click', () => fetchStorageAnalyzer());
    document.getElementById('disk-drive-select').addEventListener('change', (e) => {
        onDriveChanged(e.target.value);
    });
    document.getElementById('storage-drive-select').addEventListener('change', (e) => {
        onDriveChanged(e.target.value);
    });
    document.getElementById('btn-refresh-history').addEventListener('click', () => fetchCleaningHistory(true));
    document.getElementById('btn-clear-history').addEventListener('click', () => clearCleaningHistory());
    document.getElementById('btn-drilldown-close').addEventListener('click', () => {
        document.getElementById('storage-drilldown-card').classList.add('hidden');
    });
    document.getElementById('btn-scan-dependencies').addEventListener('click', () => fetchProjectDependencies());
    document.getElementById('btn-run-dism').addEventListener('click', () => runDismCleanup());
    document.getElementById('btn-hiber-off').addEventListener('click', () => setHibernation('off'));
    document.getElementById('btn-hiber-reduced').addEventListener('click', () => setHibernation('reduced'));
    document.getElementById('btn-launch-cleanmgr').addEventListener('click', () => launchCleanmgr());
}

// Switch View Modes
function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll('.nav-mode-btn').forEach(btn => {
        btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
    document.querySelectorAll('.view-panel').forEach(panel => {
        panel.classList.toggle('active', panel.id === `view-${viewName}`);
    });

    if (viewName === 'software_analyzer' && !state.softwareLoaded) {
        fetchSoftwareAnalysis();
    } else if (viewName === 'duplicates' && !state.duplicatesLoaded) {
        fetchDuplicates();
    } else if (viewName === 'storage_analyzer' && !state.storageData) {
        fetchStorageAnalyzer();
    } else if (viewName === 'history' && !state.historyLoaded) {
        fetchCleaningHistory();
    } else if (viewName === 'project_cleaner' && state.dependencies.length === 0) {
        fetchProjectDependencies();
    } else if (viewName === 'system_tools') {
        fetchSystemToolsStatus();
    } else if (viewName === 'large_files' && state.largeFiles.length === 0) {
        fetchLargeFiles();
    }
}

// Quick filters from Intel Strip
window.quickFilterSafety = function(level) {
    const sel = document.getElementById('select-safety-filter');
    state.safetyFilter = (state.safetyFilter === level) ? 'all' : level;
    sel.value = state.safetyFilter;
    syncIntelStripHighlight();
    renderCategories();
};

window.quickFilterUsage = function(level) {
    const sel = document.getElementById('select-usage-filter');
    state.usageFilter = (state.usageFilter === level) ? 'all' : level;
    sel.value = state.usageFilter;
    syncIntelStripHighlight();
    renderCategories();
};

function syncIntelStripHighlight() {
    document.querySelectorAll('.intel-chip').forEach(ch => ch.classList.remove('active-filter'));
    if (state.safetyFilter !== 'all') {
        const el = document.querySelector(`.intel-chip.${state.safetyFilter}`);
        if (el) el.classList.add('active-filter');
    }
    if (state.usageFilter === 'frequent') {
        const el = document.querySelector('.intel-chip.usage-frequent');
        if (el) el.classList.add('active-filter');
    } else if (state.usageFilter === 'dormant') {
        const el = document.querySelector('.intel-chip.usage-dormant');
        if (el) el.classList.add('active-filter');
    }
}

// Fetch Disk Status (supports Multi-Drive)
function populateDriveSelectors(drives) {
    if (!Array.isArray(drives) || drives.length === 0) return;
    state.availableDrives = drives;
    const html = drives.map(d =>
        `<option value="${escapeHtml(d.drive)}">${escapeHtml(d.drive)} (${escapeHtml(d.label || 'Drive')} &bull; Sisa ${d.free_gb} GB)</option>`
    ).join('');
    ['disk-drive-select', 'storage-drive-select'].forEach(id => {
        const el = document.getElementById(id);
        if (!el) return;
        const curr = state.activeDrive || 'C:';
        el.innerHTML = html;
        if (drives.some(d => d.drive === curr)) {
            el.value = curr;
        }
    });
}

function onDriveChanged(newDrive) {
    if (!newDrive) return;
    state.activeDrive = newDrive;
    state.storageData = null;
    fetchDiskStatus(false, newDrive);
    if (state.activeView === 'storage_analyzer') {
        document.getElementById('storage-drilldown-card').classList.add('hidden');
        fetchStorageAnalyzer(newDrive);
    }
}

async function fetchDiskStatus(showToastMsg = false, drive = state.activeDrive) {
    try {
        const targetDrive = drive || 'C:';
        const res = await fetch(`/api/disk?drive=${encodeURIComponent(targetDrive)}`);
        const data = await res.json();
        if (data.status === 'success') {
            if (Array.isArray(data.drives)) {
                populateDriveSelectors(data.drives);
            }
            updateDiskUI(data.disk, data.recycle_bin, data.is_admin);
            if (showToastMsg) {
                showToast(`Status kapasitas Disk ${data.disk?.drive || targetDrive} berhasil diperbarui.`, 'info');
            }
        }
    } catch (err) {
        console.error('Gagal mengambil data disk:', err);
    }
}

function updateDiskUI(disk, rb, isAdmin) {
    if (!disk) return;
    state.disk = disk;
    state.recycleBin = rb;
    state.isAdmin = !!isAdmin;
    const drv = disk.drive || 'C:';

    const titleEl = document.getElementById('disk-card-title');
    if (titleEl) titleEl.textContent = `Kapasitas Local Disk (${drv})`;

    const adminBadge = document.getElementById('admin-status-badge');
    const adminText = document.getElementById('admin-badge-text');
    const elevateBtn = document.getElementById('btn-elevate-admin');

    if (state.isAdmin) {
        adminBadge.className = 'admin-badge elevated';
        adminText.textContent = 'Mode Administrator Aktif';
        elevateBtn.style.display = 'none';
    } else {
        adminBadge.className = 'admin-badge standard';
        adminText.textContent = 'Mode Pengguna Standar';
        elevateBtn.style.display = 'inline-block';
    }

    const pill = document.getElementById('disk-health-pill');
    const pillText = document.getElementById('disk-pill-text');
    pill.className = `health-pill ${disk.status}`;

    if (disk.status === 'critical') {
        pillText.innerHTML = `Disk ${escapeHtml(drv)} Kritis &bull; Sisa ${disk.free_gb} GB`;
    } else if (disk.status === 'warning') {
        pillText.innerHTML = `Disk ${escapeHtml(drv)} Waspada &bull; Sisa ${disk.free_gb} GB`;
    } else {
        pillText.innerHTML = `Disk ${escapeHtml(drv)} Normal &bull; Sisa ${disk.free_gb} GB`;
    }

    document.getElementById('disk-status-badge').className = `badge badge-${disk.status === 'normal' ? 'neutral' : 'danger'}`;
    document.getElementById('disk-status-badge').textContent = disk.status === 'critical' ? 'Kritis' : (disk.status === 'warning' ? 'Waspada' : 'Normal');

    document.getElementById('disk-meter-fill').style.width = `${Math.min(disk.percent_used, 100)}%`;
    document.getElementById('disk-meter-fill').className = `disk-meter-fill ${disk.status}`;

    document.getElementById('disk-used-text').textContent = `Terpakai: ${disk.used_gb} GB`;
    document.getElementById('disk-pct-text').textContent = `${disk.percent_used}%`;
    document.getElementById('disk-free-text').textContent = `Sisa: ${disk.free_gb} GB`;

    document.getElementById('disk-total-val').textContent = `${disk.total_gb} GB`;
    document.getElementById('disk-used-val').textContent = `${disk.used_gb} GB`;
    document.getElementById('disk-free-val').textContent = `${disk.free_gb} GB`;

    if (rb) {
        document.getElementById('rb-size-val').textContent = rb.size_formatted || '0 B';
        document.getElementById('rb-count-val').textContent = `${rb.items} file di tempat sampah`;
    }
}

// Run Deep Scan (View 1) with Real-Time Background Progress Polling
async function runScan() {
    if (state.isScanning) return;
    state.isScanning = true;

    if (state.activeView !== 'junk_cleaner') {
        switchView('junk_cleaner');
    }

    const fillEl = document.getElementById('scan-progress-fill');
    const pctEl = document.getElementById('scan-progress-pct');
    const statusTextEl = document.getElementById('scanner-status-text');
    if (fillEl) fillEl.style.width = '3%';
    if (pctEl) pctEl.textContent = '0%';
    if (statusTextEl) statusTextEl.textContent = 'Memulai telemetri Windows & menyiapkan daftar target...';

    document.getElementById('scanning-banner').classList.remove('hidden');
    document.getElementById('btn-scan-main').disabled = true;
    document.getElementById('scan-btn-label').textContent = 'Memindai...';
    document.getElementById('scan-time-badge').textContent = 'Memindai...';
    document.getElementById('empty-state').classList.add('hidden');

    try {
        let data = null;
        try {
            const startRes = await fetch('/api/scan/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ include_large: false }),
            });
            const startJson = await startRes.json();
            if (startRes.ok && (startJson.status === 'started' || startJson.status === 'running')) {
                while (true) {
                    await new Promise(r => setTimeout(r, 220));
                    const stRes = await fetch('/api/scan/status');
                    const st = await stRes.json();
                    const pct = st.progress_pct || 0;
                    if (fillEl) fillEl.style.width = `${Math.max(4, pct)}%`;
                    if (pctEl) pctEl.textContent = `${pct}%`;
                    if (statusTextEl && st.current_target) {
                        statusTextEl.textContent = st.total_targets > 0
                            ? `Memindai (${st.scanned_count}/${st.total_targets}): ${st.current_target} • Terkumpul ${st.found_formatted || '0 B'}`
                            : st.current_target;
                    }
                    if (st.status === 'completed' && st.result) {
                        data = st.result;
                        break;
                    }
                    if (st.status === 'error') {
                        throw new Error(st.error || 'Pemindaian gagal.');
                    }
                }
            }
        } catch (asyncErr) {
            console.warn('Async scan fallback:', asyncErr);
        }

        if (!data) {
            const res = await fetch('/api/scan?include_large=false');
            data = await res.json();
        }

        state.categories = data.categories || {};
        state.safetyBreakdown = data.safety_breakdown || null;
        state.usageBreakdown = data.usage_breakdown || null;
        state.selectedPaths.clear();
        state.selectedBytes = 0;

        // Auto-select only very_safe items by default for maximum safety
        autoSelectSafeItems(true);

        document.getElementById('junk-total-size').textContent = data.total_junk_formatted || '0 B';
        document.getElementById('junk-total-files').textContent = (data.total_junk_files || 0).toLocaleString();
        document.getElementById('junk-dormant-summary').textContent = `${data.total_dormant_formatted || '0 B'} file lama (>30 hari)`;
        document.getElementById('scan-time-badge').textContent = `Selesai (${data.scan_duration_sec}s)`;

        const gainPct = state.disk && state.disk.free_bytes > 0
            ? Math.round((data.total_junk_bytes / state.disk.free_bytes) * 100)
            : 0;
        document.getElementById('potential-gain-text').textContent =
            `Potensi penambahan ruang bebas baru: +${gainPct}% (${data.total_junk_formatted})`;

        updateIntelSummaryStrip(data.safety_breakdown, data.usage_breakdown);
        renderCategories();

        showToast(`Deep scan selesai dalam ${data.scan_duration_sec}s! Ditemukan ${data.total_junk_formatted} sampah & cache.`, 'success');
    } catch (err) {
        console.error('Scan error:', err);
        showToast('Gagal melakukan pemindaian: ' + err.message, 'error');
    } finally {
        state.isScanning = false;
        document.getElementById('scanning-banner').classList.add('hidden');
        document.getElementById('btn-scan-main').disabled = false;
        document.getElementById('scan-btn-label').textContent = 'Deep Scan C:';
    }
}

function updateIntelSummaryStrip(sb, ub) {
    const strip = document.getElementById('intel-summary-strip');
    if (!sb || !ub) {
        strip.classList.add('hidden');
        return;
    }
    strip.classList.remove('hidden');

    document.getElementById('intel-very-safe-val').textContent =
        `${sb.very_safe?.size_formatted || '0 B'} (${sb.very_safe?.categories || 0} kat)`;
    document.getElementById('intel-safe-val').textContent =
        `${sb.safe?.size_formatted || '0 B'} (${sb.safe?.categories || 0} kat)`;
    document.getElementById('intel-caution-val').textContent =
        `${sb.caution?.size_formatted || '0 B'} (${sb.caution?.categories || 0} kat)`;

    document.getElementById('intel-freq-val').textContent =
        `${ub.frequent?.size_formatted || '0 B'} (${ub.frequent?.categories || 0} kat)`;

    const dormantBytes = (ub.rare?.bytes || 0) + (ub.unused?.bytes || 0);
    const dormantCats = (ub.rare?.categories || 0) + (ub.unused?.categories || 0);
    document.getElementById('intel-dormant-val').textContent =
        `${formatBytes(dormantBytes)} (${dormantCats} kat)`;
}

function autoSelectSafeItems(onlyVerySafe = true) {
    state.selectedPaths.clear();
    for (const [, cat] of Object.entries(state.categories)) {
        if (!onlyVerySafe || cat.safety === 'very_safe') {
            for (const item of (cat.items || [])) {
                state.selectedPaths.add(item.path);
            }
        }
    }
    updateSelectedCounter();
    renderCategories();
}

function handleSmartSelect(criteria) {
    state.selectedPaths.clear();
    let count = 0;
    let bytes = 0;

    if (criteria === 'none') {
        updateSelectedCounter();
        renderCategories();
        showToast('Semua centang dibatalkan.', 'info');
        return;
    }
    if (criteria === 'all') {
        selectAllVisibleItems(true);
        return;
    }
    if (criteria === 'safe_only') {
        autoSelectSafeItems(true);
        showToast('Kategori status "Sangat Aman (Nol Risiko)" otomatis dipilih.', 'info');
        return;
    }

    if (criteria === 'safe_dormant') {
        for (const [, cat] of Object.entries(state.categories)) {
            if (cat.safety === 'very_safe' || (cat.safety === 'safe' && (cat.usage_level === 'rare' || cat.usage_level === 'unused'))) {
                for (const item of (cat.items || [])) {
                    state.selectedPaths.add(item.path);
                    count++;
                    bytes += item.size_bytes;
                }
            }
        }
        updateSelectedCounter();
        renderCategories();
        showToast(`Dipilih ${count.toLocaleString()} item Sangat Aman & Cache Jarang Dipakai (${formatBytes(bytes)}).`, 'success');
        return;
    }

    if (criteria === 'dormant_30') {
        for (const [, cat] of Object.entries(state.categories)) {
            if (cat.safety === 'very_safe' || cat.safety === 'safe') {
                for (const item of (cat.items || [])) {
                    if ((item.days_unused || 0) >= 30) {
                        state.selectedPaths.add(item.path);
                        count++;
                        bytes += item.size_bytes;
                    }
                }
            }
        }
        updateSelectedCounter();
        renderCategories();
        showToast(`Dipilih ${count.toLocaleString()} file usang (>30 hari) yang aman (${formatBytes(bytes)}).`, 'success');
        return;
    }

    let minBytes = 0;
    let desc = '';
    if (criteria === 'gt_100mb') { minBytes = 100 * 1024 * 1024; desc = '>= 100 MB'; }
    else if (criteria === 'gt_50mb') { minBytes = 50 * 1024 * 1024; desc = '>= 50 MB'; }
    else if (criteria === 'gt_10mb') { minBytes = 10 * 1024 * 1024; desc = '>= 10 MB'; }
    else if (criteria === 'gt_1mb') { minBytes = 1 * 1024 * 1024; desc = '>= 1 MB'; }

    if (minBytes > 0) {
        for (const [, cat] of Object.entries(state.categories)) {
            if (cat.safety === 'risky' || cat.safety === 'do_not_delete') continue;
            for (const item of (cat.items || [])) {
                if (item.safety !== 'risky' && item.safety !== 'do_not_delete' && item.size_bytes >= minBytes) {
                    state.selectedPaths.add(item.path);
                    count++;
                    bytes += item.size_bytes;
                }
            }
        }
        updateSelectedCounter();
        renderCategories();
        showToast(`Dicentang ${count.toLocaleString()} file aman ukuran ${desc} (Total: ${formatBytes(bytes)}).`, 'success');
        return;
    }

    let topN = 0;
    if (criteria === 'top_25') topN = 25;
    else if (criteria === 'top_50') topN = 50;
    else if (criteria === 'top_100') topN = 100;

    if (topN > 0) {
        const allItems = [];
        for (const [, cat] of Object.entries(state.categories)) {
            for (const item of (cat.items || [])) {
                if (item.safety !== 'risky' && item.safety !== 'do_not_delete') {
                    allItems.push(item);
                }
            }
        }
        allItems.sort((a, b) => b.size_bytes - a.size_bytes);
        const slice = allItems.slice(0, topN);
        slice.forEach(item => {
            state.selectedPaths.add(item.path);
            bytes += item.size_bytes;
        });
        updateSelectedCounter();
        renderCategories();
        showToast(`Dicentang Top ${slice.length} file terbesar yang aman (${formatBytes(bytes)}).`, 'success');
    }
}

function selectAllVisibleItems(select) {
    if (select) {
        for (const [catId, cat] of Object.entries(state.categories)) {
            if (!categoryMatchesFilters(catId, cat)) continue;
            for (const item of getFilteredSortedItems(catId, cat)) {
                state.selectedPaths.add(item.path);
            }
        }
        showToast('Semua file yang sedang ditampilkan dicentang.', 'info');
    } else {
        state.selectedPaths.clear();
        showToast('Semua centang dibatalkan.', 'info');
    }
    updateSelectedCounter();
    renderCategories();
}

function updateSelectedCounter() {
    let bytes = 0;
    for (const [, cat] of Object.entries(state.categories)) {
        for (const item of (cat.items || [])) {
            if (state.selectedPaths.has(item.path)) {
                bytes += item.size_bytes;
            }
        }
    }
    state.selectedBytes = bytes;

    const count = state.selectedPaths.size;
    const cleanBtn = document.getElementById('btn-clean-selected');
    const cleanText = document.getElementById('clean-selected-text');
    const pill = document.getElementById('selection-summary-pill');

    if (count > 0) {
        cleanBtn.disabled = false;
        cleanText.innerHTML = `Bersihkan (${count.toLocaleString()} item &bull; ${formatBytes(bytes)})`;
        if (pill) {
            pill.className = 'selection-pill has-selected';
            pill.innerHTML = `✓ ${count.toLocaleString()} item dipilih (${formatBytes(bytes)})`;
        }
    } else {
        cleanBtn.disabled = true;
        cleanText.textContent = 'Bersihkan Terpilih';
        if (pill) {
            pill.className = 'selection-pill';
            pill.textContent = '0 file dipilih (0 B)';
        }
    }
}

function matchesUsageFilter(usageLevel, filterVal) {
    if (!filterVal || filterVal === 'all') return true;
    if (filterVal === 'dormant') return usageLevel === 'rare' || usageLevel === 'unused';
    return usageLevel === filterVal;
}

function categoryMatchesFilters(catId, cat) {
    const group = CATEGORY_GROUPS[catId] || 'other';
    if (state.activeCategoryTab !== 'all' && state.activeCategoryTab !== group) return false;
    if (state.safetyFilter !== 'all' && cat.safety !== state.safetyFilter) return false;
    if (state.usageFilter !== 'all' && !matchesUsageFilter(cat.usage_level, state.usageFilter)) {
        // Also keep if any individual items inside match usageFilter
        const anyItemMatches = (cat.items || []).some(it => matchesUsageFilter(it.usage_level, state.usageFilter));
        if (!anyItemMatches) return false;
    }
    return true;
}

function getFilteredSortedItems(catId, cat) {
    let items = (cat.items || []).slice();
    const minSizeBytes = state.minSizeFilterMb * 1024 * 1024;

    if (minSizeBytes > 0) {
        items = items.filter(it => it.size_bytes >= minSizeBytes);
    }
    if (state.usageFilter !== 'all' && !matchesUsageFilter(cat.usage_level, state.usageFilter)) {
        items = items.filter(it => matchesUsageFilter(it.usage_level, state.usageFilter));
    }
    if (state.searchQuery) {
        items = items.filter(it =>
            it.name.toLowerCase().includes(state.searchQuery) ||
            it.path.toLowerCase().includes(state.searchQuery) ||
            (it.extension && it.extension.toLowerCase().includes(state.searchQuery)) ||
            (it.safety_label && it.safety_label.toLowerCase().includes(state.searchQuery)) ||
            (it.usage_label && it.usage_label.toLowerCase().includes(state.searchQuery))
        );
    }

    const override = state.categorySortOverrides[catId];
    let sortCol = 'size';
    let sortDir = 'desc';

    if (override) {
        sortCol = override.col;
        sortDir = override.dir;
    } else if (state.sortBy === 'size_asc') { sortCol = 'size'; sortDir = 'asc'; }
    else if (state.sortBy === 'size_desc') { sortCol = 'size'; sortDir = 'desc'; }
    else if (state.sortBy === 'safety_desc') { sortCol = 'safety'; sortDir = 'desc'; }
    else if (state.sortBy === 'usage_asc') { sortCol = 'usage'; sortDir = 'asc'; }
    else if (state.sortBy === 'usage_desc') { sortCol = 'usage'; sortDir = 'desc'; }
    else if (state.sortBy === 'date_desc') { sortCol = 'date'; sortDir = 'desc'; }
    else if (state.sortBy === 'date_asc') { sortCol = 'date'; sortDir = 'asc'; }
    else if (state.sortBy === 'name_asc') { sortCol = 'name'; sortDir = 'asc'; }

    items.sort((a, b) => {
        if (sortCol === 'size') {
            return sortDir === 'asc' ? a.size_bytes - b.size_bytes : b.size_bytes - a.size_bytes;
        }
        if (sortCol === 'safety') {
            const diff = (b.safety_rank || 0) - (a.safety_rank || 0);
            return sortDir === 'asc' ? -diff : diff;
        }
        if (sortCol === 'usage') {
            const diff = (a.usage_rank || 0) - (b.usage_rank || 0);
            return sortDir === 'asc' ? (diff || (b.size_bytes - a.size_bytes)) : (-diff || (b.size_bytes - a.size_bytes));
        }
        if (sortCol === 'date') {
            const ta = a.modified_timestamp || 0;
            const tb = b.modified_timestamp || 0;
            return sortDir === 'asc' ? ta - tb : tb - ta;
        }
        if (sortCol === 'name') {
            return sortDir === 'asc' ? a.name.localeCompare(b.name) : b.name.localeCompare(a.name);
        }
        return b.size_bytes - a.size_bytes;
    });

    return items;
}

window.toggleCategorySort = function(catId, col) {
    const current = state.categorySortOverrides[catId];
    if (current && current.col === col) {
        state.categorySortOverrides[catId] = {
            col,
            dir: current.dir === 'desc' ? 'asc' : 'desc'
        };
    } else {
        state.categorySortOverrides[catId] = {
            col,
            dir: (col === 'name' || col === 'usage') ? 'asc' : 'desc'
        };
    }
    renderCategories();
};

function renderCategories() {
    const container = document.getElementById('categories-container');
    const emptyState = document.getElementById('empty-state');

    const catEntries = Object.entries(state.categories);
    if (catEntries.length === 0) {
        container.classList.add('hidden');
        emptyState.classList.remove('hidden');
        return;
    }

    container.classList.remove('hidden');
    emptyState.classList.add('hidden');
    container.innerHTML = '';

    catEntries.sort(([, a], [, b]) => {
        if (state.sortBy === 'size_desc') return b.total_bytes - a.total_bytes;
        if (state.sortBy === 'size_asc') return a.total_bytes - b.total_bytes;
        if (state.sortBy === 'safety_desc') return ((b.safety_rank || 0) - (a.safety_rank || 0)) || (b.total_bytes - a.total_bytes);
        if (state.sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (b.total_bytes - a.total_bytes);
        if (state.sortBy === 'usage_desc') return ((b.usage_rank || 0) - (a.usage_rank || 0)) || (b.total_bytes - a.total_bytes);
        if (state.sortBy === 'count_desc') return b.total_files - a.total_files;
        if (state.sortBy === 'name_asc') return a.name.localeCompare(b.name);
        return b.total_bytes - a.total_bytes;
    });

    let renderedCount = 0;

    for (const [catId, cat] of catEntries) {
        if (!categoryMatchesFilters(catId, cat)) continue;

        const filteredItems = getFilteredSortedItems(catId, cat);
        if (filteredItems.length === 0 && (state.searchQuery || state.minSizeFilterMb > 0)) {
            continue;
        }

        renderedCount++;
        const icon = CATEGORY_ICONS[catId] || '📁';
        const safetyClass = cat.safety || 'safe';
        const safetyEmoji = cat.safety_emoji || (safetyClass === 'very_safe' ? '🟢' : '🔵');
        const safetyLabel = cat.safety_label || (safetyClass === 'very_safe' ? 'Sangat Aman' : 'Aman (Cache)');
        const usageClass = cat.usage_level || 'unused';
        const usageEmoji = cat.usage_emoji || '📁';
        const usageLabel = cat.usage_label || 'Tidak diketahui';
        const recClass = cat.recommendation || 'safe_to_clean';
        const recLabel = cat.recommendation_label || '';

        const allSelected = filteredItems.length > 0 && filteredItems.every(i => state.selectedPaths.has(i.path));
        const isExpanded = state.expandedCategories.has(catId);

        const override = state.categorySortOverrides[catId];
        const activeCol = override ? override.col : (state.sortBy.startsWith('date') ? 'date' : (state.sortBy.startsWith('name') ? 'name' : (state.sortBy.startsWith('safety') ? 'safety' : (state.sortBy.startsWith('usage') ? 'usage' : 'size'))));
        const activeDir = override ? override.dir : (state.sortBy.endsWith('_asc') ? 'asc' : 'desc');
        const ind = (col) => activeCol === col ? (activeDir === 'desc' ? '▼' : '▲') : '';

        const hasPartialDormant = (cat.dormant_bytes || 0) > 0 && (cat.dormant_percent || 0) < 100 && catId !== 'recycle_bin';

        const card = document.createElement('div');
        card.className = `cat-card ${isExpanded ? 'expanded' : ''}`;
        card.id = `cat-card-${catId}`;

        card.innerHTML = `
            <div class="cat-card-header" data-cat-id="${catId}">
                <div class="cat-header-left">
                    <label class="custom-chk" onclick="event.stopPropagation();">
                        <input type="checkbox" class="cat-master-chk" data-cat-id="${catId}" ${allSelected ? 'checked' : ''}>
                        <span class="chk-box"></span>
                    </label>
                    <div class="cat-icon-badge">${icon}</div>
                    <div>
                        <div class="cat-title-text" style="flex-wrap: wrap;">
                            <span>${escapeHtml(cat.name)}</span>
                            <span class="safety-pill ${safetyClass}" title="${escapeHtml(cat.safety_reason || '')}">
                                ${safetyEmoji} ${escapeHtml(safetyLabel)}
                            </span>
                            <span class="usage-pill ${usageClass}" title="${escapeHtml(cat.usage_detail || '')}">
                                ${usageEmoji} ${escapeHtml(usageLabel)}
                            </span>
                            ${recLabel ? `<span class="rec-pill ${recClass}">${escapeHtml(recLabel)}</span>` : ''}
                        </div>
                        <div class="cat-desc-text">
                            ${escapeHtml(cat.description || '')}
                            ${cat.usage_detail ? ` &bull; <span style="color: var(--text-secondary);">${escapeHtml(cat.usage_detail)}</span>` : ''}
                        </div>
                    </div>
                </div>

                <div class="cat-header-right">
                    <span class="cat-files-pill">${cat.total_files.toLocaleString()} file</span>
                    <span class="cat-size-pill">${cat.size_formatted}</span>
                    ${hasPartialDormant ? `
                        <button class="btn btn-outline-cyan btn-xs" onclick="event.stopPropagation(); cleanSpecificCategory('${catId}', 30)" title="Bersihkan hanya file cache lama (>30 hari) dan biarkan cache aktif baru">
                            Hapus &gt;30hr (${cat.dormant_formatted})
                        </button>
                    ` : ''}
                    <button class="btn btn-outline-danger btn-xs" onclick="event.stopPropagation(); cleanSpecificCategory('${catId}', 0)" title="Bersihkan seluruh kategori ini">
                        Bersihkan
                    </button>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="cat-chevron">
                        <polyline points="6 9 12 15 18 9"></polyline>
                    </svg>
                </div>
            </div>

            <div class="cat-items-wrapper">
                <div class="cat-safety-banner">
                    <div><strong>🛡️ Mengapa ${escapeHtml(safetyLabel)}:</strong> ${escapeHtml(cat.safety_reason || '-')}</div>
                    <div><strong>💡 Dampak Hapus:</strong> ${escapeHtml(cat.delete_impact || '-')}</div>
                </div>
                ${(cat.subfolder_summary && cat.subfolder_summary.length > 1) ? `
                    <div class="subfolder-chips-row">
                        <span style="color: var(--text-muted); font-weight: 600;">📁 Sub-folder terbesar:</span>
                        ${cat.subfolder_summary.map(sf => `
                            <span class="subfolder-chip">${escapeHtml(sf.name)}: <strong>${escapeHtml(sf.size_formatted)}</strong></span>
                        `).join('')}
                    </div>
                ` : ''}
                <table class="items-table">
                    <thead>
                        <tr>
                            <th style="width: 40px;">Pilih</th>
                            <th class="sortable ${activeCol === 'name' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'name')">
                                Nama File &amp; Lokasi <span class="sort-indicator">${ind('name')}</span>
                            </th>
                            <th class="sortable ${activeCol === 'safety' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'safety')" style="width: 190px;">
                                Keamanan <span class="sort-indicator">${ind('safety')}</span>
                            </th>
                            <th class="sortable ${activeCol === 'usage' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'usage')" style="width: 165px;">
                                Pemakaian / Umur <span class="sort-indicator">${ind('usage')}</span>
                            </th>
                            <th class="sortable ${activeCol === 'size' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'size')" style="width: 110px;">
                                Ukuran <span class="sort-indicator">${ind('size')}</span>
                            </th>
                            <th class="sortable ${activeCol === 'date' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'date')" style="width: 135px;">
                                Modifikasi <span class="sort-indicator">${ind('date')}</span>
                            </th>
                            <th style="width: 85px; text-align: right;">Aksi</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${filteredItems.map(item => `
                            <tr id="row-${encodePathId(item.path)}">
                                <td>
                                    <label class="custom-chk">
                                        <input type="checkbox" class="item-chk" data-path="${encodeURIComponent(item.path)}" ${state.selectedPaths.has(item.path) ? 'checked' : ''}>
                                        <span class="chk-box"></span>
                                    </label>
                                </td>
                                <td>
                                    <div class="file-name-cell">
                                        <span class="file-ext-icon">${escapeHtml((item.extension || '').replace('.', '') || 'FILE')}</span>
                                        <div style="overflow: hidden;">
                                            <div class="file-meta-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</div>
                                            <div class="file-meta-path" title="${escapeHtml(item.path)}">${escapeHtml(item.path)}</div>
                                        </div>
                                    </div>
                                </td>
                                <td>
                                    <span class="safety-pill ${item.safety || 'safe'}" title="${escapeHtml(item.safety_reason || '')}">
                                        ${item.safety_emoji || ''} ${escapeHtml(item.safety_label || 'Aman')}
                                    </span>
                                    <div class="reason-subtext">${escapeHtml(item.recommendation_label || '')}</div>
                                </td>
                                <td>
                                    <span class="usage-pill ${item.usage_level || 'unused'}">
                                        ${item.usage_emoji || ''} ${escapeHtml(item.usage_label || '-')}
                                    </span>
                                    <div class="reason-subtext">${escapeHtml(item.age_label || '')}</div>
                                </td>
                                <td class="file-size-cell">${escapeHtml(item.size_formatted)}</td>
                                <td style="color: var(--text-muted);">${escapeHtml(item.modified_date || '-')}</td>
                                <td>
                                    <div class="file-actions-cell">
                                        <button class="action-icon-btn" data-path="${encodeURIComponent(item.path)}" onclick="openInExplorerEncoded(this)" title="Buka di Windows Explorer">
                                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                            </svg>
                                        </button>
                                        <button class="action-icon-btn delete-icon" data-path="${encodeURIComponent(item.path)}" onclick="deleteSingleFileEncoded(this, 'junk')" title="Hapus file ini">
                                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                                <polyline points="3 6 5 6 21 6"></polyline>
                                                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"></path>
                                            </svg>
                                        </button>
                                    </div>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        `;

        const header = card.querySelector('.cat-card-header');
        header.addEventListener('click', () => {
            card.classList.toggle('expanded');
            if (card.classList.contains('expanded')) {
                state.expandedCategories.add(catId);
            } else {
                state.expandedCategories.delete(catId);
            }
        });

        const masterChk = card.querySelector('.cat-master-chk');
        masterChk.addEventListener('change', (e) => {
            const isChecked = e.target.checked;
            filteredItems.forEach(item => {
                if (isChecked) state.selectedPaths.add(item.path);
                else state.selectedPaths.delete(item.path);
            });
            card.querySelectorAll('.item-chk').forEach(chk => { chk.checked = isChecked; });
            updateSelectedCounter();
        });

        card.querySelectorAll('.item-chk').forEach(chk => {
            chk.addEventListener('change', (e) => {
                const path = decodeURIComponent(e.target.getAttribute('data-path'));
                if (e.target.checked) state.selectedPaths.add(path);
                else state.selectedPaths.delete(path);
                masterChk.checked = filteredItems.every(i => state.selectedPaths.has(i.path));
                updateSelectedCounter();
            });
        });

        container.appendChild(card);
    }

    if (renderedCount === 0) {
        container.innerHTML = `
            <div class="empty-state" style="padding: 40px 20px;">
                <h3>Tidak Ada Item Cocok dengan Filter</h3>
                <p>Coba ubah filter Keamanan, Frekuensi Pemakaian, atau kata kunci pencarian.</p>
            </div>
        `;
    }
}

// =========================================================================
// VIEW 2: Software & Aplikasi Terpasang (Usage & Safety Telemetry)
// =========================================================================

async function fetchSoftwareAnalysis(forceMsg = false) {
    const tableWrap = document.getElementById('software-table-wrap');
    tableWrap.innerHTML = '<div class="loading-placeholder">Menganalisis software terpasang &amp; membaca telemetri pemakaian Windows...</div>';

    try {
        const res = await fetch('/api/software');
        const data = await res.json();
        state.softwareItems = data.items || [];
        state.softwareStats = data.stats || null;
        state.softwareLoaded = true;

        if (state.softwareStats) {
            const st = state.softwareStats;
            document.getElementById('sw-stat-total').textContent = st.total_apps;
            document.getElementById('sw-stat-drive-c').textContent = `${st.apps_on_c} di Drive C:`;
            document.getElementById('sw-stat-frequent').textContent = st.frequent_count;
            document.getElementById('sw-stat-unused').textContent = st.rare_unused_count;
            document.getElementById('sw-stat-safe').textContent = st.safe_uninstall_count;
            document.getElementById('sw-stat-reclaim').textContent = `Potensi hemat C: ${st.reclaimable_c_formatted}`;
            document.getElementById('sw-stat-critical').textContent = st.critical_system_count;
            const swSubCount = document.getElementById('sw-subtab-count');
            if (swSubCount) swSubCount.textContent = st.total_apps;
        }

        renderSoftwareTable();
        if (forceMsg) {
            showToast(`Analisis ${state.softwareItems.length} software selesai dalam ${data.scan_duration_sec}s.`, 'success');
        }
    } catch (err) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Gagal memuat daftar software: ${escapeHtml(err.message)}</div>`;
    }
}

window.quickFilterSoftware = function(safetyVal, usageVal) {
    document.getElementById('sw-filter-safety').value = safetyVal;
    document.getElementById('sw-filter-usage').value = usageVal;
    renderSoftwareTable();
};

function renderSoftwareTable() {
    const tableWrap = document.getElementById('software-table-wrap');
    const badge = document.getElementById('sw-count-badge');

    const query = (document.getElementById('sw-search-input').value || '').toLowerCase().trim();
    const driveFilter = document.getElementById('sw-filter-drive').value;
    const sourceFilterEl = document.getElementById('sw-filter-source');
    const sourceFilter = sourceFilterEl ? sourceFilterEl.value : 'all';
    const safetyFilter = document.getElementById('sw-filter-safety').value;
    const usageFilter = document.getElementById('sw-filter-usage').value;
    const sortBy = document.getElementById('sw-sort-by').value;

    let list = state.softwareItems.slice();

    if (query) {
        list = list.filter(sw =>
            sw.display_name.toLowerCase().includes(query) ||
            sw.publisher.toLowerCase().includes(query) ||
            (sw.safety_reason && sw.safety_reason.toLowerCase().includes(query))
        );
    }
    if (driveFilter === 'C:') {
        list = list.filter(sw => sw.on_drive_c);
    } else if (driveFilter === 'non_c') {
        list = list.filter(sw => !sw.on_drive_c);
    }
    if (sourceFilter !== 'all') {
        list = list.filter(sw => (sw.source || 'Registry (Win32)') === sourceFilter);
    }
    if (safetyFilter !== 'all') {
        list = list.filter(sw => sw.safety === safetyFilter);
    }
    if (usageFilter !== 'all') {
        list = list.filter(sw => matchesUsageFilter(sw.usage_level, usageFilter));
    }

    list.sort((a, b) => {
        if (sortBy === 'size_desc') return (b.size_bytes - a.size_bytes) || (b.safety_rank - a.safety_rank);
        if (sortBy === 'safety_desc') return ((b.safety_rank || 0) - (a.safety_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'usage_desc') return ((b.usage_rank || 0) - (a.usage_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'name_asc') return a.display_name.localeCompare(b.display_name);
        return b.size_bytes - a.size_bytes;
    });

    const sumBytes = list.reduce((acc, sw) => acc + (sw.size_bytes || 0), 0);
    badge.textContent = `${list.length} Software (${formatBytes(sumBytes)})`;

    if (list.length === 0) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Tidak ada software yang sesuai dengan filter tersebut.</div>`;
        return;
    }

    tableWrap.innerHTML = `
        <table class="items-table">
            <thead>
                <tr>
                    <th>Nama Software &amp; Publisher</th>
                    <th style="width: 70px;">Drive</th>
                    <th style="width: 115px;">Ukuran</th>
                    <th style="width: 225px;">Frekuensi Pemakaian</th>
                    <th style="width: 245px;">Status Keamanan &amp; Rekomendasi</th>
                    <th style="width: 130px; text-align: right;">Aksi Aman</th>
                </tr>
            </thead>
            <tbody>
                ${list.map(sw => `
                    <tr>
                        <td>
                            <div class="file-meta-name" title="${escapeHtml(sw.display_name)}">
                                ${escapeHtml(sw.display_name)}
                                <span class="source-badge ${(sw.source || '').includes('Store') ? 'uwp' : 'win32'}">${(sw.source || '').includes('Store') ? 'Store UWP' : 'Win32'}</span>
                            </div>
                            <div class="reason-subtext">
                                ${escapeHtml(sw.publisher)} &bull; v${escapeHtml(sw.version)}
                                ${sw.install_date !== '-' ? ` &bull; Instal: ${escapeHtml(sw.install_date)}` : ''}
                            </div>
                        </td>
                        <td>
                            <span class="drive-pill ${sw.on_drive_c ? 'drive-c' : 'drive-other'}">${escapeHtml(sw.drive)}</span>
                        </td>
                        <td class="file-size-cell">${escapeHtml(sw.size_formatted)}</td>
                        <td>
                            <span class="usage-pill ${sw.usage_level}">
                                ${sw.usage_emoji} ${escapeHtml(sw.usage_label)}
                            </span>
                            <div class="reason-subtext">${escapeHtml(sw.usage_detail || '-')}</div>
                        </td>
                        <td>
                            <span class="safety-pill ${sw.safety}" title="${escapeHtml(sw.delete_impact || '')}">
                                ${sw.safety_emoji} ${escapeHtml(sw.safety_label)}
                            </span>
                            <div class="reason-subtext">${escapeHtml(sw.safety_reason || '')}</div>
                        </td>
                        <td>
                            <div class="file-actions-cell">
                                ${sw.install_location ? `
                                    <button class="action-icon-btn" data-path="${encodeURIComponent(sw.install_location)}" onclick="openInExplorerEncoded(this)" title="Buka folder instalasi di Explorer">
                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                        </svg>
                                    </button>
                                ` : ''}
                                ${sw.safety === 'do_not_delete' ? `
                                    <span class="btn btn-xs btn-disabled-locked" title="Dilindungi: komponen sistem/driver penting">Dilindungi</span>
                                ` : `
                                    <button class="btn btn-xs ${sw.safety === 'safe' ? 'btn-outline-cyan' : 'btn-secondary'}" onclick="openWindowsAppsSettings('${escapeHtml(sw.display_name).replace(/'/g, '')}')" title="Buka Windows Apps & Features untuk uninstall resmi">
                                        Apps Settings
                                    </button>
                                `}
                            </div>
                        </td>
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;
}

async function openWindowsAppsSettings(appName = '') {
    try {
        await fetch('/api/software/open-apps-settings', { method: 'POST' });
        if (appName) {
            showToast(`Membuka Windows Installed Apps — silakan cari "${appName}" untuk uninstall resmi & aman.`, 'info');
        } else {
            showToast('Membuka Windows Installed Apps Settings...', 'info');
        }
    } catch (err) {
        showToast('Gagal membuka Windows Settings.', 'error');
    }
}

window.switchSoftwareSubTab = function(tabName) {
    state.softwareSubTab = tabName;
    const isInstalled = tabName === 'installed';
    document.getElementById('btn-sw-subtab-installed').classList.toggle('active', isInstalled);
    document.getElementById('btn-sw-subtab-startup').classList.toggle('active', !isInstalled);
    document.getElementById('sw-subview-installed').classList.toggle('hidden', !isInstalled);
    document.getElementById('sw-subview-startup').classList.toggle('hidden', isInstalled);
    document.getElementById('btn-scan-software').classList.toggle('hidden', !isInstalled);
    document.getElementById('btn-open-win-apps').classList.toggle('hidden', !isInstalled);
    document.getElementById('btn-scan-startup').classList.toggle('hidden', isInstalled);

    if (!isInstalled && !state.startupLoaded) {
        fetchStartupAnalysis();
    }
};

window.quickFilterStartup = function(statusVal, safetyVal) {
    document.getElementById('startup-filter-status').value = statusVal;
    document.getElementById('startup-filter-safety').value = safetyVal;
    renderStartupTable();
};

async function fetchStartupAnalysis(forceMsg = false) {
    const tableWrap = document.getElementById('startup-table-wrap');
    tableWrap.innerHTML = `<div class="loading-placeholder">⏳ Memindai Registry Run, Startup Folder &amp; status StartupApproved...</div>`;

    try {
        const res = await fetch('/api/startup');
        const data = await res.json();
        state.startupItems = data.items || [];
        state.startupStats = data.stats || null;
        state.startupLoaded = true;

        if (state.startupStats) {
            const st = state.startupStats;
            document.getElementById('startup-stat-total').textContent = st.total_items;
            document.getElementById('startup-stat-scopes').textContent = `${st.hkcu_count} User • ${st.hklm_count} System`;
            document.getElementById('startup-stat-enabled').textContent = st.enabled_count;
            document.getElementById('startup-stat-disabled').textContent = st.disabled_count;
            document.getElementById('startup-stat-safe').textContent = st.safe_disable_count;
            document.getElementById('startup-stat-critical').textContent = st.critical_count;
            const badge = document.getElementById('startup-subtab-count');
            if (badge) badge.textContent = st.total_items;
        }

        renderStartupTable();
        if (forceMsg) {
            showToast(`Analisis ${state.startupItems.length} program startup selesai (${data.scan_duration_sec}s).`, 'success');
        }
    } catch (err) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Gagal memuat daftar startup: ${escapeHtml(err.message)}</div>`;
    }
}

function renderStartupTable() {
    const tableWrap = document.getElementById('startup-table-wrap');
    const badge = document.getElementById('startup-count-badge');

    const query = (document.getElementById('startup-search-input').value || '').toLowerCase().trim();
    const statusFilter = document.getElementById('startup-filter-status').value;
    const safetyFilter = document.getElementById('startup-filter-safety').value;
    const sortBy = document.getElementById('startup-sort-by').value;

    let list = state.startupItems.slice();

    if (query) {
        list = list.filter(it =>
            it.name.toLowerCase().includes(query) ||
            (it.command && it.command.toLowerCase().includes(query)) ||
            (it.safety_reason && it.safety_reason.toLowerCase().includes(query))
        );
    }
    if (statusFilter === 'enabled') {
        list = list.filter(it => it.enabled);
    } else if (statusFilter === 'disabled') {
        list = list.filter(it => !it.enabled);
    }
    if (safetyFilter !== 'all') {
        list = list.filter(it => it.safety === safetyFilter);
    }

    list.sort((a, b) => {
        if (sortBy === 'enabled_first') return (Number(b.enabled) - Number(a.enabled)) || ((b.safety_rank || 0) - (a.safety_rank || 0));
        if (sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (Number(b.enabled) - Number(a.enabled));
        if (sortBy === 'name_asc') return a.name.localeCompare(b.name);
        return (Number(b.enabled) - Number(a.enabled)) || ((b.safety_rank || 0) - (a.safety_rank || 0)) || a.name.localeCompare(b.name);
    });

    badge.textContent = `${list.length} Startup`;

    if (list.length === 0) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Tidak ada item startup yang cocok dengan filter tersebut.</div>`;
        return;
    }

    tableWrap.innerHTML = `
        <table class="items-table">
            <thead>
                <tr>
                    <th>Program &amp; Lokasi Registry/Folder</th>
                    <th style="width: 135px;">Status Boot</th>
                    <th style="width: 215px;">Aktivitas Pemakaian</th>
                    <th style="width: 245px;">Keamanan &amp; Rekomendasi</th>
                    <th style="width: 155px; text-align: right;">Kontrol Startup</th>
                </tr>
            </thead>
            <tbody>
                ${list.map(it => `
                    <tr>
                        <td>
                            <div class="file-meta-name" title="${escapeHtml(it.name)}">
                                ${escapeHtml(it.name)}
                                <span class="source-badge ${it.scope === 'HKCU' ? 'uwp' : 'win32'}">${escapeHtml(it.scope)} &bull; ${escapeHtml(it.kind)}</span>
                            </div>
                            <div class="startup-cmd-text" title="${escapeHtml(it.command)}">${escapeHtml(it.command)}</div>
                            <div class="reason-subtext">${escapeHtml(it.location_label)}</div>
                        </td>
                        <td>
                            <span class="startup-status-pill ${it.enabled ? 'enabled' : 'disabled'}">
                                ${it.enabled ? '⚡ Aktif Boot' : '⏸️ Nonaktif'}
                            </span>
                        </td>
                        <td>
                            <span class="usage-pill ${it.usage_level}">
                                ${it.usage_emoji} ${escapeHtml(it.usage_label)}
                            </span>
                            <div class="reason-subtext">${escapeHtml(it.usage_detail || '-')}</div>
                        </td>
                        <td>
                            <span class="safety-pill ${it.safety}" title="${escapeHtml(it.impact_label || '')}">
                                ${it.safety_emoji} ${escapeHtml(it.safety_label)}
                            </span>
                            <div class="reason-subtext">${escapeHtml(it.safety_reason || '')}</div>
                        </td>
                        <td>
                            <div class="file-actions-cell">
                                ${it.safety === 'do_not_delete' ? `
                                    <span class="btn btn-xs btn-disabled-locked" title="Komponen sistem/driver vital — dilindungi">Dilindungi</span>
                                ` : (it.can_toggle ? `
                                    <button class="btn btn-xs ${it.enabled ? 'btn-outline-cyan' : 'btn-secondary'}"
                                        data-name="${encodeURIComponent(it.name)}"
                                        data-kind="${encodeURIComponent(it.kind)}"
                                        data-enable="${it.enabled ? 'false' : 'true'}"
                                        onclick="toggleStartupItemEncoded(this)"
                                        title="${escapeHtml(it.impact_label || '')}">
                                        ${it.enabled ? '⏸️ Nonaktifkan' : '▶️ Aktifkan'}
                                    </button>
                                ` : `
                                    <button class="btn btn-xs btn-secondary" onclick="openWindowsStartupSettings()" title="Item HKLM sistem dikelola via Windows Startup Settings / Task Manager">
                                        Task Mgr
                                    </button>
                                `)}
                            </div>
                        </td>
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;
}

window.toggleStartupItemEncoded = async function(btn) {
    const entryName = decodeURIComponent(btn.getAttribute('data-name') || '');
    const kind = decodeURIComponent(btn.getAttribute('data-kind') || '');
    const enable = btn.getAttribute('data-enable') === 'true';
    btn.disabled = true;

    try {
        const res = await fetch('/api/startup/toggle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: entryName, kind, enable }),
        });
        const data = await res.json();
        if (res.ok && data.status === 'success') {
            showToast(data.message, 'success');
            await fetchStartupAnalysis(false);
        } else {
            showToast(data.message || 'Gagal mengubah status startup.', 'error');
            btn.disabled = false;
        }
    } catch (err) {
        showToast(`Error startup toggle: ${err.message}`, 'error');
        btn.disabled = false;
    }
};

async function openWindowsStartupSettings() {
    try {
        await fetch('/api/startup/open-settings', { method: 'POST' });
        showToast('Membuka Windows Startup Apps Settings...', 'info');
    } catch (err) {
        showToast('Gagal membuka Windows Startup Settings.', 'error');
    }
}

// =========================================================================
// VIEW 3: File Raksasa & Installer Lama (Per-File Safety & Usage)
// =========================================================================

async function fetchLargeFiles() {
    const minSize = document.getElementById('select-large-size').value;
    const filterType = document.getElementById('select-large-type').value;
    const safety = document.getElementById('select-large-safety').value;
    const usage = document.getElementById('select-large-usage').value;
    const tableWrap = document.getElementById('large-table-wrap');

    tableWrap.innerHTML = '<div class="loading-placeholder">Memindai file besar &amp; menilai tingkat keamanan tiap file...</div>';

    try {
        const res = await fetch(`/api/scan-large?min_large=${minSize}&filter_type=${filterType}&safety=${safety}&usage=${usage}`);
        const data = await res.json();
        const result = data.result || {};
        state.largeFiles = result.items || [];
        state.largeSelectedPaths.clear();
        updateLargeSelectedCounter();

        document.getElementById('large-count-badge').textContent = `${result.total_files || 0} File (${result.size_formatted || '0 B'})`;
        renderLargeFilesTable();
    } catch (err) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Gagal memuat: ${escapeHtml(err.message)}</div>`;
    }
}

function renderLargeFilesTable() {
    const tableWrap = document.getElementById('large-table-wrap');
    const sortBy = document.getElementById('select-large-sort').value;

    if (state.largeFiles.length === 0) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Tidak ditemukan file besar yang cocok dengan kriteria filter.</div>`;
        return;
    }

    const sorted = state.largeFiles.slice().sort((a, b) => {
        if (sortBy === 'safety_desc') return ((b.safety_rank || 0) - (a.safety_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'date_desc') return (b.modified_timestamp || 0) - (a.modified_timestamp || 0);
        return b.size_bytes - a.size_bytes;
    });

    tableWrap.innerHTML = `
        <table class="items-table">
            <thead>
                <tr>
                    <th style="width: 40px;">Pilih</th>
                    <th>Nama File &amp; Lokasi</th>
                    <th style="width: 220px;">Status Keamanan</th>
                    <th style="width: 155px;">Pemakaian / Umur</th>
                    <th style="width: 110px;">Ukuran</th>
                    <th style="width: 135px;">Modifikasi</th>
                    <th style="width: 85px; text-align: right;">Aksi</th>
                </tr>
            </thead>
            <tbody>
                ${sorted.map(lf => `
                    <tr id="row-large-${encodePathId(lf.path)}">
                        <td>
                            <label class="custom-chk">
                                <input type="checkbox" class="large-chk" data-path="${encodeURIComponent(lf.path)}" ${state.largeSelectedPaths.has(lf.path) ? 'checked' : ''}>
                                <span class="chk-box"></span>
                            </label>
                        </td>
                        <td>
                            <div class="file-meta-name" title="${escapeHtml(lf.name)}">${escapeHtml(lf.name)}</div>
                            <div class="file-meta-path" title="${escapeHtml(lf.path)}">${escapeHtml(lf.path)}</div>
                        </td>
                        <td>
                            <span class="safety-pill ${lf.safety}" title="${escapeHtml(lf.delete_impact || '')}">
                                ${lf.safety_emoji || ''} ${escapeHtml(lf.safety_label || lf.safety)}
                            </span>
                            <div class="reason-subtext">${escapeHtml(lf.safety_reason || '')}</div>
                        </td>
                        <td>
                            <span class="usage-pill ${lf.usage_level}">
                                ${lf.usage_emoji || ''} ${escapeHtml(lf.usage_label || '-')}
                            </span>
                            <div class="reason-subtext">${escapeHtml(lf.age_label || '-')}</div>
                        </td>
                        <td class="file-size-cell">${escapeHtml(lf.size_formatted)}</td>
                        <td style="color: var(--text-muted);">${escapeHtml(lf.modified_date || '-')}</td>
                        <td>
                            <div class="file-actions-cell">
                                <button class="action-icon-btn" data-path="${encodeURIComponent(lf.path)}" onclick="openInExplorerEncoded(this)" title="Buka di Windows Explorer">
                                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                        <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                    </svg>
                                </button>
                                <button class="action-icon-btn delete-icon" data-path="${encodeURIComponent(lf.path)}" onclick="deleteSingleFileEncoded(this, 'large')" title="Hapus file ini">
                                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                        <polyline points="3 6 5 6 21 6"></polyline>
                                        <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"></path>
                                    </svg>
                                </button>
                            </div>
                        </td>
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;

    tableWrap.querySelectorAll('.large-chk').forEach(chk => {
        chk.addEventListener('change', (e) => {
            const p = decodeURIComponent(e.target.getAttribute('data-path'));
            if (e.target.checked) state.largeSelectedPaths.add(p);
            else state.largeSelectedPaths.delete(p);
            updateLargeSelectedCounter();
        });
    });
}

function selectSafeLargeFiles() {
    state.largeSelectedPaths.clear();
    let bytes = 0;
    for (const lf of state.largeFiles) {
        if (lf.safety === 'very_safe' || lf.safety === 'safe') {
            state.largeSelectedPaths.add(lf.path);
            bytes += lf.size_bytes;
        }
    }
    updateLargeSelectedCounter();
    renderLargeFilesTable();
    if (state.largeSelectedPaths.size > 0) {
        showToast(`Dicentang ${state.largeSelectedPaths.size} file berstatus Sangat Aman / Aman (${formatBytes(bytes)}). File berisiko tetap aman tidak dicentang.`, 'success');
    } else {
        showToast('Tidak ada file berstatus Sangat Aman/Aman pada hasil filter saat ini. Periksa label kuning (Review) secara manual.', 'info');
    }
}

function updateLargeSelectedCounter() {
    const btn = document.getElementById('btn-large-delete-selected');
    const countSpan = document.getElementById('large-selected-count');
    countSpan.textContent = state.largeSelectedPaths.size;
    btn.disabled = state.largeSelectedPaths.size === 0;
}

// =========================================================================
// VIEW 3B: Duplicate File Finder (SHA-256 Deduplicator)
// =========================================================================

async function fetchDuplicates(forceMsg = false) {
    const minMb = document.getElementById('select-dup-min-size').value;
    const container = document.getElementById('duplicates-container');
    container.innerHTML = '<div class="loading-placeholder">Menjalankan pemindaian duplikat 3 tahap (Size → Partial Hash → SHA-256)...</div>';

    try {
        const res = await fetch(`/api/scan-duplicates?min_mb=${minMb}`);
        const data = await res.json();
        state.duplicateGroups = data.groups || [];
        state.duplicatesLoaded = true;

        document.getElementById('dup-stat-groups').textContent = (data.total_groups || 0).toLocaleString();
        document.getElementById('dup-stat-copies').textContent = (data.total_duplicate_files || 0).toLocaleString();
        document.getElementById('dup-stat-reclaim').textContent = data.reclaimable_formatted || '0 B';
        document.getElementById('dup-stat-scanned').textContent =
            `${(data.total_scanned_files || 0).toLocaleString()} file diperiksa (${data.scan_duration_sec}s)`;

        // Auto-select redundant copies while leaving originals untouched
        selectDuplicateCopiesOnly(false);

        if (forceMsg) {
            showToast(`Ditemukan ${data.total_groups} grup duplikat (${data.reclaimable_formatted} bisa dihemat).`, 'success');
        }
    } catch (err) {
        container.innerHTML = `<div class="loading-placeholder">Gagal memindai duplikat: ${escapeHtml(err.message)}</div>`;
    }
}

function selectDuplicateCopiesOnly(showNotification = true) {
    state.duplicateSelectedPaths.clear();
    let bytes = 0;
    for (const grp of state.duplicateGroups) {
        for (const f of (grp.files || [])) {
            if (!f.is_keep_recommended) {
                state.duplicateSelectedPaths.add(f.path);
                bytes += f.size_bytes;
            }
        }
    }
    updateDuplicateSelectedCounter();
    renderDuplicates();
    if (showNotification && state.duplicateGroups.length > 0) {
        showToast(`Dipilih ${state.duplicateSelectedPaths.size} salinan duplikat (${formatBytes(bytes)}). 1 salinan asli per grup tetap aman!`, 'info');
    }
}

function updateDuplicateSelectedCounter() {
    const btn = document.getElementById('btn-dup-delete-selected');
    const span = document.getElementById('dup-selected-count');
    span.textContent = state.duplicateSelectedPaths.size;
    btn.disabled = state.duplicateSelectedPaths.size === 0;
}

function renderDuplicates() {
    const container = document.getElementById('duplicates-container');
    if (state.duplicateGroups.length === 0) {
        container.innerHTML = `
            <div class="empty-state" style="padding: 44px 20px;">
                <h3>🎉 Tidak Ada File Duplikat Ditemukan</h3>
                <p>Tidak ditemukan file kembar identik di atas batas ukuran yang dipilih.</p>
            </div>
        `;
        return;
    }

    container.innerHTML = state.duplicateGroups.map(grp => `
        <div class="dup-group-card">
            <div class="dup-group-header">
                <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
                    <strong>🪞 ${escapeHtml(grp.primary_name)}</strong>
                    <span class="dup-hash-tag" title="SHA-256: ${escapeHtml(grp.sha256)}">SHA-256: ${escapeHtml(grp.sha256_short)}</span>
                    <span class="cat-files-pill">${grp.count} salinan &times; ${escapeHtml(grp.size_formatted)}</span>
                </div>
                <span class="safety-pill safe">Potensi Hemat: ${escapeHtml(grp.wasted_formatted)}</span>
            </div>
            <div class="cat-items-wrapper expanded" style="max-height: none;">
                <table class="items-table">
                    <thead>
                        <tr>
                            <th style="width: 40px;">Pilih</th>
                            <th>Nama File &amp; Lokasi</th>
                            <th style="width: 215px;">Status Keamanan</th>
                            <th style="width: 110px;">Ukuran</th>
                            <th style="width: 135px;">Modifikasi</th>
                            <th style="width: 70px; text-align: right;">Buka</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${(grp.files || []).map(f => `
                            <tr class="${f.is_keep_recommended ? 'dup-original-row' : ''}">
                                <td>
                                    <label class="custom-chk">
                                        <input type="checkbox" class="dup-chk" data-path="${encodeURIComponent(f.path)}" ${state.duplicateSelectedPaths.has(f.path) ? 'checked' : ''}>
                                        <span class="chk-box"></span>
                                    </label>
                                </td>
                                <td>
                                    <div class="file-meta-name">${escapeHtml(f.name)}</div>
                                    <div class="file-meta-path" title="${escapeHtml(f.path)}">${escapeHtml(f.path)}</div>
                                </td>
                                <td>
                                    <span class="safety-pill ${f.is_keep_recommended ? 'very_safe' : 'safe'}">
                                        ${f.safety_emoji} ${escapeHtml(f.safety_label)}
                                    </span>
                                    <div class="reason-subtext">${escapeHtml(f.safety_reason)}</div>
                                </td>
                                <td class="file-size-cell">${escapeHtml(f.size_formatted)}</td>
                                <td style="color: var(--text-muted);">${escapeHtml(f.modified_date || '-')}</td>
                                <td>
                                    <div class="file-actions-cell">
                                        <button class="action-icon-btn" data-path="${encodeURIComponent(f.path)}" onclick="openInExplorerEncoded(this)" title="Buka di Explorer">
                                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                            </svg>
                                        </button>
                                    </div>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `).join('');

    container.querySelectorAll('.dup-chk').forEach(chk => {
        chk.addEventListener('change', (e) => {
            const p = decodeURIComponent(e.target.getAttribute('data-path'));
            if (e.target.checked) state.duplicateSelectedPaths.add(p);
            else state.duplicateSelectedPaths.delete(p);
            updateDuplicateSelectedCounter();
        });
    });
}

// =========================================================================
// VIEW 4: Project Dependencies (Active vs Dormant Project Detection)
// =========================================================================

async function fetchProjectDependencies() {
    const tableWrap = document.getElementById('dependencies-table-wrap');
    const badge = document.getElementById('dep-count-badge');

    tableWrap.innerHTML = '<div class="loading-placeholder">Mencari folder node_modules / .venv &amp; mengecek kapan proyek terakhir diedit...</div>';

    try {
        const res = await fetch('/api/scan-dependencies');
        const data = await res.json();
        state.dependencies = data.items || [];

        badge.textContent = `${data.total_items || 0} Folder (${data.size_formatted || '0 B'})`;

        if (state.dependencies.length === 0) {
            tableWrap.innerHTML = `<div class="loading-placeholder">🎉 Bersih! Tidak ditemukan folder node_modules atau venv berukuran besar di folder proyek Anda.</div>`;
            return;
        }

        tableWrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th>Proyek &amp; Tipe</th>
                        <th>Status Keamanan &amp; Rekomendasi</th>
                        <th style="width: 165px;">Aktivitas Proyek</th>
                        <th style="width: 110px;">Ukuran</th>
                        <th style="width: 100px; text-align: right;">Aksi</th>
                    </tr>
                </thead>
                <tbody>
                    ${state.dependencies.map(dep => `
                        <tr id="row-dep-${encodePathId(dep.path)}">
                            <td>
                                <strong>${escapeHtml(dep.project_name)}</strong>
                                <div style="font-size: 11px; color: var(--accent-cyan); font-weight: 600;">${escapeHtml(dep.dependency_type)}</div>
                                <div class="file-meta-path" title="${escapeHtml(dep.path)}">${escapeHtml(dep.path)}</div>
                            </td>
                            <td>
                                <span class="safety-pill ${dep.safety}">${dep.safety_emoji || ''} ${escapeHtml(dep.safety_label || dep.safety)}</span>
                                <span class="rec-pill ${dep.recommendation || 'safe_to_clean'}" style="margin-left: 4px;">${escapeHtml(dep.recommendation_label || '')}</span>
                                <div class="reason-subtext">${escapeHtml(dep.safety_reason || '')}</div>
                            </td>
                            <td>
                                <span class="usage-pill ${dep.usage_level}">${dep.usage_emoji || ''} ${escapeHtml(dep.usage_label || '-')}</span>
                                <div class="reason-subtext">Edit: ${escapeHtml(dep.age_label || '-')} (${escapeHtml(dep.modified_date || '-')})</div>
                            </td>
                            <td class="file-size-cell">${escapeHtml(dep.size_formatted)}</td>
                            <td>
                                <div class="file-actions-cell">
                                    <button class="action-icon-btn" data-path="${encodeURIComponent(dep.path)}" onclick="openInExplorerEncoded(this)" title="Buka folder di Explorer">
                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                        </svg>
                                    </button>
                                    <button class="action-icon-btn delete-icon" data-path="${encodeURIComponent(dep.path)}" onclick="deleteSingleFileEncoded(this, 'dep')" title="Hapus dependencies ini">
                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                            <polyline points="3 6 5 6 21 6"></polyline>
                                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"></path>
                                        </svg>
                                    </button>
                                </div>
                            </td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        `;

        showToast(`Ditemukan ${data.total_items} folder dependencies (${data.size_formatted}).`, 'success');
    } catch (err) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Gagal memindai dependencies: ${escapeHtml(err.message)}</div>`;
    }
}

// =========================================================================
// VIEW 5: Storage Analyzer (With Safety Labels)
// =========================================================================

async function fetchStorageAnalyzer(drive = state.activeDrive) {
    const targetDrive = drive || 'C:';
    const rootContainer = document.getElementById('storage-root-list');
    const userContainer = document.getElementById('storage-user-list');
    const userCard = document.getElementById('storage-user-card');
    const rootTitle = document.getElementById('storage-root-title');

    if (rootTitle) rootTitle.textContent = `Folder Utama di Root Drive ${targetDrive}\\`;
    rootContainer.innerHTML = `<div class="loading-placeholder">Menganalisis alokasi folder root ${escapeHtml(targetDrive)}\\...</div>`;
    userContainer.innerHTML = '<div class="loading-placeholder">Menganalisis alokasi profil pengguna...</div>';

    try {
        const res = await fetch(`/api/storage-analyzer?drive=${encodeURIComponent(targetDrive)}`);
        const data = await res.json();
        state.storageData = data;
        const drvRes = data.drive || targetDrive;

        const renderList = (items, scale) => items.map(rf => `
            <div class="storage-bar-item clickable" data-path="${encodeURIComponent(rf.path)}" onclick="inspectStorageEncoded(this)" title="Klik untuk menelusuri isi sub-folder di dalam ${escapeHtml(rf.path)}">
                <div class="storage-bar-info" style="gap: 8px; flex-wrap: wrap;">
                    <span class="storage-bar-name">
                        ${escapeHtml(rf.name)}
                        <span class="safety-pill ${rf.safety || 'caution'}" style="margin-left: 6px;">${rf.safety_emoji || ''} ${escapeHtml(rf.safety_label || '')}</span>
                    </span>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <span class="storage-bar-size">${escapeHtml(rf.size_formatted)} (${rf.percent_of_used}%)</span>
                        <span class="btn btn-xs btn-secondary">🔎 Telusuri</span>
                    </div>
                </div>
                <div class="storage-bar-track">
                    <div class="storage-bar-fill" style="width: ${Math.min(rf.percent_of_used * scale, 100)}%;"></div>
                </div>
                <div class="reason-subtext">
                    <code>${escapeHtml(rf.path)}</code> &bull; ${escapeHtml(rf.description || '')}
                </div>
            </div>
        `).join('') || '<div class="loading-placeholder">Tidak ada data folder.</div>';

        rootContainer.innerHTML = renderList(data.root_folders || [], 1.5);
        const userItems = data.user_folders || [];
        if (userCard) {
            userCard.classList.toggle('hidden', userItems.length === 0);
        }
        if (userItems.length > 0) {
            userContainer.innerHTML = renderList(userItems, 2.0);
        }
        showToast(`Analisis kapasitas Disk ${drvRes} dimuat. Klik folder mana saja untuk menelusuri isinya!`, 'info');
    } catch (err) {
        rootContainer.innerHTML = `<div class="loading-placeholder">Gagal menganalisis: ${escapeHtml(err.message)}</div>`;
        userContainer.innerHTML = `<div class="loading-placeholder">Gagal menganalisis.</div>`;
    }
}

// =========================================================================
// VIEW 5B: Riwayat Pembersihan (Persistent History Log)
// =========================================================================

async function fetchCleaningHistory(forceMsg = false) {
    const wrap = document.getElementById('history-table-wrap');
    wrap.innerHTML = '<div class="loading-placeholder">Memuat riwayat pembersihan...</div>';

    try {
        const res = await fetch('/api/history?limit=100');
        const data = await res.json();
        state.historyData = data;
        state.historyLoaded = true;

        document.getElementById('hist-stat-freed').textContent = data.lifetime_freed_formatted || '0 B';
        document.getElementById('hist-stat-runs').textContent = (data.total_clean_runs || 0).toLocaleString();
        document.getElementById('hist-stat-items').textContent = (data.total_items_deleted || 0).toLocaleString();
        document.getElementById('hist-stat-modes').textContent = `${data.recycle_runs || 0} / ${data.permanent_runs || 0}`;
        document.getElementById('hist-count-badge').textContent = `${data.total_entries || 0} Entri`;

        const entries = data.entries || [];
        if (entries.length === 0) {
            wrap.innerHTML = '<div class="loading-placeholder">Belum ada pembersihan nyata yang tercatat. Catatan otomatis muncul setelah membersihkan cache, file duplikat, file besar, atau Recycle Bin.</div>';
            return;
        }

        wrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th style="width: 165px;">Waktu</th>
                        <th>Aktivitas Pembersihan</th>
                        <th style="width: 75px;">Drive</th>
                        <th style="width: 135px;">Metode</th>
                        <th style="width: 110px;">Item Dihapus</th>
                        <th style="width: 165px;">Ruang Bebas (Disk)</th>
                        <th style="width: 115px; text-align: right;">Dihasilkan</th>
                    </tr>
                </thead>
                <tbody>
                    ${entries.map(e => `
                        <tr>
                            <td class="file-date-cell">${escapeHtml(e.date)}</td>
                            <td>
                                <div class="file-meta-name">${escapeHtml(e.detail || e.action)}</div>
                                <div class="reason-subtext">Aksi: <code>${escapeHtml(e.action)}</code>${e.skipped_count ? ` &bull; Dilewati: ${e.skipped_count}` : ''}</div>
                            </td>
                            <td><span class="drive-pill drive-c">${escapeHtml(e.drive || 'C:')}</span></td>
                            <td>
                                <span class="source-badge ${e.delete_mode === 'recycle' ? 'uwp' : 'win32'}">
                                    ${e.delete_mode === 'recycle' ? '♻️ Recycle Bin' : '⚡ Permanen'}
                                </span>
                            </td>
                            <td class="file-date-cell">${(e.deleted_count || 0).toLocaleString()} item</td>
                            <td class="file-date-cell">${e.free_before_gb || 0} GB &rarr; <strong>${e.free_after_gb || 0} GB</strong></td>
                            <td class="file-size-cell" style="color: #6ee7b7;">+${escapeHtml(e.freed_formatted || '0 B')}</td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        `;
        if (forceMsg) {
            showToast(`Riwayat diperbarui (${entries.length} entri).`, 'info');
        }
    } catch (err) {
        wrap.innerHTML = `<div class="loading-placeholder">Gagal memuat riwayat: ${escapeHtml(err.message)}</div>`;
    }
}

async function clearCleaningHistory() {
    if (!confirm('Hapus seluruh catatan riwayat pembersihan? (File di disk tidak terpengaruh.)')) return;
    try {
        const res = await fetch('/api/history/clear', { method: 'POST' });
        const data = await res.json();
        if (data.status === 'success') {
            state.historyLoaded = false;
            showToast('Riwayat pembersihan telah dikosongkan.', 'info');
            fetchCleaningHistory(false);
        }
    } catch (err) {
        showToast(`Gagal menghapus riwayat: ${err.message}`, 'error');
    }
}

window.inspectStorageEncoded = function(el) {
    const p = decodeURIComponent(el.getAttribute('data-path'));
    inspectStoragePath(p);
};

async function inspectStoragePath(targetPath) {
    const card = document.getElementById('storage-drilldown-card');
    const listEl = document.getElementById('drilldown-list');
    const bcEl = document.getElementById('drilldown-breadcrumbs');
    const upBtn = document.getElementById('btn-drilldown-up');

    card.classList.remove('hidden');
    listEl.innerHTML = `<div class="loading-placeholder">Menghitung ukuran sub-folder di <code>${escapeHtml(targetPath)}</code>...</div>`;
    card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    try {
        const res = await fetch(`/api/storage-analyzer/inspect?path=${encodeURIComponent(targetPath)}`);
        const data = await res.json();
        if (data.status !== 'success') {
            listEl.innerHTML = `<div class="loading-placeholder">${escapeHtml(data.message || 'Gagal membuka folder.')}</div>`;
            return;
        }

        bcEl.innerHTML = (data.breadcrumbs || []).map((b, i) => `
            ${i > 0 ? '<span style="color: var(--text-muted);">/</span>' : ''}
            <button class="breadcrumb-btn" data-path="${encodeURIComponent(b.path)}" onclick="inspectStorageEncoded(this)">${escapeHtml(b.name)}</button>
        `).join('');

        if (data.parent_path) {
            upBtn.disabled = false;
            upBtn.onclick = () => inspectStoragePath(data.parent_path);
        } else {
            upBtn.disabled = true;
            upBtn.onclick = null;
        }

        const items = data.items || [];
        if (items.length === 0) {
            listEl.innerHTML = '<div class="loading-placeholder">Folder ini kosong atau tidak dapat diakses.</div>';
            return;
        }

        listEl.innerHTML = items.map(item => `
            <div class="storage-bar-item ${item.is_dir ? 'clickable' : ''}" ${item.is_dir ? `data-path="${encodeURIComponent(item.path)}" onclick="inspectStorageEncoded(this)"` : ''}>
                <div class="storage-bar-info" style="gap: 8px; flex-wrap: wrap;">
                    <span class="storage-bar-name">
                        ${item.is_dir ? '📁' : '📄'} ${escapeHtml(item.name)}
                        <span class="safety-pill ${item.safety}" style="margin-left: 6px;">${item.safety_emoji} ${escapeHtml(item.safety_label)}</span>
                        <span class="usage-pill ${item.usage_level}" style="margin-left: 4px;">${item.usage_emoji} ${escapeHtml(item.age_label)}</span>
                    </span>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <span class="storage-bar-size">${escapeHtml(item.size_formatted)} (${item.percent_of_parent}%)</span>
                        <button class="action-icon-btn" data-path="${encodeURIComponent(item.path)}" onclick="event.stopPropagation(); openInExplorerEncoded(this);" title="Buka di Windows Explorer">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg">
                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                            </svg>
                        </button>
                    </div>
                </div>
                <div class="storage-bar-track">
                    <div class="storage-bar-fill" style="width: ${Math.min(item.percent_of_parent, 100)}%;"></div>
                </div>
                <div class="reason-subtext">
                    <code>${escapeHtml(item.path)}</code> &bull; ${escapeHtml(item.description || '')}
                </div>
            </div>
        `).join('');
    } catch (err) {
        listEl.innerHTML = `<div class="loading-placeholder">Gagal menelusuri: ${escapeHtml(err.message)}</div>`;
    }
}

// =========================================================================
// VIEW 6: Windows System Tools
// =========================================================================

async function fetchSystemToolsStatus() {
    try {
        const res = await fetch('/api/system-tools/status');
        const data = await res.json();
        const summary = data.summary;
        if (summary && summary.hibernation) {
            const hiber = summary.hibernation;
            document.getElementById('hiber-status-val').textContent = hiber.enabled ? 'Aktif' : 'Nonaktif';
            document.getElementById('hiber-size-val').textContent = hiber.size_formatted;
        }
    } catch (err) {
        console.error('Gagal memuat status sistem:', err);
    }
}

async function runDismCleanup() {
    const consoleWrap = document.getElementById('dism-console-wrap');
    const consoleOutput = document.getElementById('dism-console-output');
    const btn = document.getElementById('btn-run-dism');

    consoleWrap.classList.remove('hidden');
    consoleOutput.textContent = '[INFO] Menjalankan DISM Component Store Cleanup...\nMohon tunggu 1 hingga 3 menit...';
    btn.disabled = true;

    try {
        const res = await fetch('/api/system-tools/dism', { method: 'POST' });
        const data = await res.json();
        if (data.status === 'success') {
            consoleOutput.textContent = `[SUKSES] ${data.message}\n\n${data.output || ''}`;
            showToast('Pembersihan DISM WinSxS berhasil diselesaikan!', 'success');
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, state.recycleBin, state.isAdmin);
        } else {
            consoleOutput.textContent = `[ERROR] ${data.message}\n\n${data.output || ''}`;
            showToast(data.message, 'error');
        }
    } catch (err) {
        consoleOutput.textContent = `[ERROR JARINGAN] ${err.message}`;
        showToast('Gagal menghubungi server.', 'error');
    } finally {
        btn.disabled = false;
    }
}

async function setHibernation(mode) {
    if (!confirm(`Konfirmasi pengaturan hibernation mode '${mode}'?`)) return;
    showToast('Mengatur hibernation...', 'info');
    try {
        const res = await fetch('/api/system-tools/hibernation', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode })
        });
        const data = await res.json();
        if (data.status === 'success') {
            showToast(data.message, 'success');
            fetchSystemToolsStatus();
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, state.recycleBin, state.isAdmin);
        } else {
            showToast(data.message, 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
}

async function launchCleanmgr() {
    showToast('Membuka Windows Disk Cleanup...', 'info');
    try {
        await fetch('/api/system-tools/cleanmgr', { method: 'POST' });
    } catch (err) {
        showToast('Gagal membuka Cleanmgr.', 'error');
    }
}

async function elevateToAdmin() {
    showToast('Meminta izin Administrator dari Windows (UAC)...', 'info');
    try {
        const res = await fetch('/api/system-tools/elevate', { method: 'POST' });
        const data = await res.json();
        if (data.status === 'success') {
            showToast('Aplikasi sedang diluncurkan ulang sebagai Administrator!', 'success');
        } else {
            showToast('Gagal meminta hak administrator. Klik kanan run.bat lalu "Run as administrator".', 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
}

// =========================================================================
// Confirmation Modal & Safe Deletion Execution
// =========================================================================

function updateModalConfirmLabel() {
    const dryRun = document.getElementById('modal-dry-run-chk').checked;
    const modeRadio = document.querySelector('input[name="modal-delete-mode"]:checked');
    const mode = modeRadio ? modeRadio.value : 'permanent';
    const btn = document.getElementById('btn-modal-confirm');
    if (dryRun) {
        btn.textContent = 'Jalankan Simulasi (Dry Run)';
    } else if (mode === 'recycle') {
        btn.textContent = 'Pindah ke Recycle Bin';
    } else {
        btn.textContent = 'Hapus Permanen Sekarang';
    }
}

function openConfirmModal(source = 'junk', singleItem = null) {
    state.pendingCleanTarget = source;
    state.pendingSingleItem = singleItem;

    let totalBytes = 0;
    let itemCount = 0;
    const counts = { very_safe: 0, safe: 0, caution: 0, risky: 0 };

    if (singleItem) {
        itemCount = 1;
        totalBytes = singleItem.size_bytes || 0;
        const s = singleItem.safety || 'caution';
        if (counts[s] !== undefined) counts[s]++;
    } else {
        const pathSet = source === 'large'
            ? state.largeSelectedPaths
            : (source === 'duplicates' ? state.duplicateSelectedPaths : state.selectedPaths);
        if (pathSet.size === 0) return;
        itemCount = pathSet.size;

        if (source === 'large') {
            for (const lf of state.largeFiles) {
                if (pathSet.has(lf.path)) {
                    totalBytes += lf.size_bytes;
                    if (counts[lf.safety] !== undefined) counts[lf.safety]++;
                }
            }
        } else if (source === 'duplicates') {
            for (const grp of state.duplicateGroups) {
                for (const f of (grp.files || [])) {
                    if (pathSet.has(f.path)) {
                        totalBytes += f.size_bytes;
                        const s = f.is_keep_recommended ? 'risky' : 'safe';
                        if (counts[s] !== undefined) counts[s]++;
                    }
                }
            }
        } else {
            for (const [, cat] of Object.entries(state.categories)) {
                for (const item of (cat.items || [])) {
                    if (pathSet.has(item.path)) {
                        totalBytes += item.size_bytes;
                        const s = item.safety || cat.safety || 'safe';
                        if (counts[s] !== undefined) counts[s]++;
                    }
                }
            }
        }
    }

    document.getElementById('modal-files-count').textContent = `${itemCount.toLocaleString()} Item`;
    document.getElementById('modal-files-size').textContent = formatBytes(totalBytes);
    document.getElementById('modal-summary-text').textContent = singleItem
        ? `Apakah Anda yakin ingin membersihkan "${singleItem.name}"?`
        : `Apakah Anda yakin ingin membersihkan ${itemCount.toLocaleString()} item terpilih?`;
    document.getElementById('modal-dry-run-chk').checked = false;

    // Smart default: auto-pick Recycle Bin if any caution/risky item or user duplicate is included
    const defaultMode = (counts.caution > 0 || counts.risky > 0 || source === 'duplicates') ? 'recycle' : 'permanent';
    const targetRadio = document.querySelector(`input[name="modal-delete-mode"][value="${defaultMode}"]`);
    if (targetRadio) targetRadio.checked = true;

    const warnBox = document.getElementById('modal-safety-breakdown');
    if (counts.risky > 0 || counts.caution > 0) {
        warnBox.classList.remove('hidden');
        warnBox.innerHTML =
            `<strong>⚠️ Perhatian Pilihan Anda:</strong> Termasuk ` +
            (counts.risky > 0 ? `<strong>${counts.risky} item Risiko Tinggi</strong> ` : '') +
            (counts.caution > 0 ? `<strong>${counts.caution} item Perlu Review</strong>` : '') +
            `. Mode <strong>Pindah ke Recycle Bin</strong> otomatis dipilih agar file masih bisa di-restore.`;
    } else {
        warnBox.classList.add('hidden');
        warnBox.innerHTML = '';
    }

    updateModalConfirmLabel();
    document.getElementById('confirm-modal').classList.remove('hidden');
}

function closeConfirmModal() {
    document.getElementById('confirm-modal').classList.add('hidden');
}

async function executeClean() {
    const dryRun = document.getElementById('modal-dry-run-chk').checked;
    const modeRadio = document.querySelector('input[name="modal-delete-mode"]:checked');
    const moveToRecycle = modeRadio ? (modeRadio.value === 'recycle') : false;
    const source = state.pendingCleanTarget;
    const singleItem = state.pendingSingleItem;
    closeConfirmModal();

    const paths = singleItem
        ? [singleItem.path]
        : Array.from(
            source === 'large'
                ? state.largeSelectedPaths
                : (source === 'duplicates' ? state.duplicateSelectedPaths : state.selectedPaths)
        );

    showToast(
        dryRun
            ? 'Menjalankan simulasi pembersihan...'
            : (moveToRecycle ? 'Memindahkan item ke Recycle Bin...' : 'Sedang membersihkan file secara permanen...'),
        'info'
    );

    try {
        const res = await fetch('/api/delete-items', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths, dry_run: dryRun, move_to_recycle: moveToRecycle })
        });
        const data = await res.json();

        if (data.status === 'success') {
            if (dryRun) {
                showToast(`[SIMULASI] ${data.deleted_count.toLocaleString()} item aman diproses (${data.freed_formatted}).`, 'success');
            } else {
                const actionVerb = moveToRecycle ? 'dipindahkan ke Recycle Bin' : 'dibersihkan permanen';
                const toastMsg = moveToRecycle
                    ? `Berhasil memindahkan ${data.deleted_count.toLocaleString()} item ke Recycle Bin (${data.freed_formatted}). Kosongkan Bin jika ingin langsung membebaskan C:.`
                    : `Berhasil membersihkan ${data.deleted_count.toLocaleString()} item! Ruang bebas bertambah ${data.freed_formatted}.`;
                showToast(toastMsg, 'success');

                const rbInfo = data.new_recycle_bin || state.recycleBin;
                state.historyLoaded = false;
                if (data.new_disk_info) {
                    updateDiskUI(data.new_disk_info, rbInfo, state.isAdmin);
                }

                if (source === 'large' || source === 'single_large') {
                    setTimeout(() => fetchLargeFiles(), 500);
                } else if (source === 'duplicates') {
                    setTimeout(() => fetchDuplicates(), 500);
                } else {
                    const banner = document.getElementById('results-banner');
                    document.getElementById('results-title').textContent = moveToRecycle
                        ? 'Dipindahkan ke Recycle Bin!'
                        : 'Pembersihan Sukses!';
                    document.getElementById('results-desc').textContent =
                        `${data.deleted_count.toLocaleString()} item ${actionVerb} (${data.freed_formatted}) | Dilewati karena aktif/proteksi: ${data.skipped_count.toLocaleString()} file.`;
                    banner.classList.remove('hidden');
                    setTimeout(() => runScan(), 800);
                }
            }
        } else {
            showToast('Pembersihan gagal: ' + (data.message || 'Error tidak diketahui'), 'error');
        }
    } catch (err) {
        showToast('Gagal menghubungi server: ' + err.message, 'error');
    }
}

window.cleanSpecificCategory = async function(categoryId, minAgeDays = 0) {
    const msg = minAgeDays > 0
        ? `Bersihkan HANYA file berusia > ${minAgeDays} hari dalam kategori ini? File cache baru akan tetap disimpan.`
        : `Bersihkan seluruh file dalam kategori ini?`;
    if (!confirm(msg)) return;

    showToast('Sedang membersihkan kategori...', 'info');
    try {
        const res = await fetch('/api/delete-category', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ category_id: categoryId, dry_run: false, min_age_days: minAgeDays })
        });
        const data = await res.json();

        if (data.status === 'success') {
            state.historyLoaded = false;
            showToast(`Berhasil dibersihkan: ${data.freed_formatted || '0 B'} (${data.deleted_count || 0} item).`, 'success');
            const rbInfo = data.new_recycle_bin || state.recycleBin;
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, rbInfo, state.isAdmin);
            setTimeout(() => runScan(), 800);
        } else {
            showToast('Gagal: ' + data.message, 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
};

window.deleteSingleFileEncoded = async function(btn, source = 'junk') {
    const path = decodeURIComponent(btn.getAttribute('data-path'));
    if (source === 'large') {
        const item = state.largeFiles.find(x => x.path === path);
        if (item) {
            openConfirmModal('single_large', item);
            return;
        }
    }

    if (!confirm(`Hapus item ini secara aman?\n${path}`)) return;

    try {
        const res = await fetch('/api/delete-items', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths: [path], dry_run: false })
        });
        const data = await res.json();
        if (data.status === 'success') {
            showToast(`Berhasil dihapus (${data.freed_formatted})`, 'success');
            state.selectedPaths.delete(path);
            state.largeSelectedPaths.delete(path);
            updateSelectedCounter();
            updateLargeSelectedCounter();

            const prefix = source === 'large' ? 'row-large-' : (source === 'dep' ? 'row-dep-' : 'row-');
            const row = document.getElementById(`${prefix}${encodePathId(path)}`);
            if (row) row.remove();

            if (source === 'large') {
                state.largeFiles = state.largeFiles.filter(x => x.path !== path);
            } else if (source === 'dep') {
                state.dependencies = state.dependencies.filter(x => x.path !== path);
            }

            const rbInfo = data.new_recycle_bin || state.recycleBin;
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, rbInfo, state.isAdmin);
        } else {
            showToast('Gagal menghapus file.', 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
};

window.openInExplorerEncoded = async function(btn) {
    const path = decodeURIComponent(btn.getAttribute('data-path'));
    showToast('Membuka lokasi di Windows Explorer...', 'info');
    try {
        const res = await fetch('/api/open-folder', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path })
        });
        const data = await res.json();
        if (!data.opened) showToast('File/folder tidak ditemukan di disk.', 'error');
    } catch (err) {
        showToast('Gagal membuka explorer: ' + err.message, 'error');
    }
};

async function emptyRecycleBin() {
    const drv = state.activeDrive || 'C:';
    if (!confirm(`Apakah Anda yakin ingin mengosongkan tempat sampah (Recycle Bin) Disk ${drv}?`)) return;
    showToast(`Mengosongkan Recycle Bin ${drv}...`, 'info');
    try {
        const res = await fetch('/api/empty-recycle-bin', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ drive: drv }),
        });
        const data = await res.json();
        if (data.status === 'success') {
            state.historyLoaded = false;
            showToast('Tempat sampah berhasil dikosongkan!', 'success');
            updateDiskUI(data.disk, data.recycle_bin, state.isAdmin);
        } else {
            showToast('Gagal mengosongkan tempat sampah.', 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
}

// Helpers
function formatBytes(bytes) {
    if (!bytes || bytes < 1024) return (bytes || 0) + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function encodePathId(path) {
    return btoa(unescape(encodeURIComponent(path))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;

    let icon = 'ℹ️';
    if (type === 'success') icon = '✅';
    else if (type === 'error') icon = '❌';

    toast.innerHTML = `<span>${icon}</span><span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(100%)';
        toast.style.transition = 'all 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, 4500);
}
