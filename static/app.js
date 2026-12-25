/**
 * DiskPurge v4.0 Frontend Logic
 * Multi-drive cache/hidden junk scanning, Administrator UAC handoff,
 * DriverStore/DISM recovery, storage drill-down, duplicate/dependency cleanup,
 * and software/startup telemetry.
 */

const state = {
    theme: 'dark',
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
    safetyFilter: 'all',
    usageFilter: 'all',
    sortBy: 'size_desc',
    categorySortOverrides: {},
    expandedCategories: new Set(),
    isScanning: false,
    hasScanned: false,

    // Multi-drive & Hidden scan scope
    activeDrive: 'C:',
    scanDriveScope: 'ALL',
    includeHidden: true,
    availableDrives: [],

    // Files Cleanup sub-tabs ('large' | 'duplicates' | 'dependencies')
    filesSubTab: 'large',
    largeFiles: [],
    largeSelectedPaths: new Set(),
    largeLoaded: false,

    duplicateGroups: [],
    duplicateSelectedPaths: new Set(),
    duplicatesLoaded: false,

    dependencies: [],
    dependenciesLoaded: false,

    // Software & Startup sub-tabs
    softwareItems: [],
    softwareStats: null,
    softwareLoaded: false,
    softwareSubTab: 'installed',
    startupItems: [],
    startupStats: null,
    startupLoaded: false,

    // Storage Analyzer
    storageData: null,

    // System Tools, History & Whitelist
    systemSubTab: 'tools',
    driverDuplicates: [],
    driverSelectedPublished: new Set(),
    historyData: null,
    historyLoaded: false,
    whitelistEntries: [],
    whitelistLoaded: false,

    // Modal & focus restore
    pendingCleanTarget: 'junk',
    pendingSingleItem: null,
    lastFocusedElement: null,
};

const CATEGORY_GROUPS = {
    user_temp: 'temp',
    windows_temp: 'temp',
    directx_cache: 'temp',
    thumbcache: 'temp',

    windows_update_download: 'system',
    delivery_optimization: 'system',
    crash_dumps: 'system',
    windows_logs: 'system',
    updater_download_cache: 'system',
    nvidia_installer_cache: 'system',

    windows_upgrade_cache: 'hidden',
    hidden_drive_leftovers: 'hidden',
    hidden_multi_drive_junk: 'hidden',

    npm_cache: 'dev',
    pip_cache: 'dev',
    gradle_cache: 'dev',
    vscode_cache: 'dev',
    antigravity_cache: 'dev',
    go_build_cache: 'dev',
    playwright_cache: 'dev',
    rust_cargo_cache: 'dev',
    nuget_cache: 'dev',
    yarn_cache: 'dev',
    pnpm_cache: 'dev',
    jetbrains_cache: 'dev',
    android_cache: 'dev',
    pkg_manager_cache: 'dev',
    ai_ml_cache: 'dev',

    chrome_cache: 'browser',
    edge_cache: 'browser',
    brave_cache: 'browser',
    firefox_cache: 'browser',
    opera_cache: 'browser',

    spotify_cache: 'app',
    discord_cache: 'app',
    telegram_cache: 'app',
    whatsapp_cache: 'app',
    canva_cache: 'app',
    figma_cache: 'app',
    zoom_cache: 'app',
    tiktok_cache: 'app',
    modern_app_caches: 'app',
    steam_cache: 'app',
    adobe_media_cache: 'app',

    recycle_bin: 'hidden',
    large_files: 'large_files',
};

document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    initEventListeners();
    fetchDiskStatus();
});

function initTheme() {
    let saved = 'dark';
    try {
        saved = localStorage.getItem('diskpurge_theme') || 'dark';
    } catch (_) {
        saved = 'dark';
    }
    applyTheme(saved === 'light' ? 'light' : 'dark', false);
}

function applyTheme(theme, persist = true) {
    state.theme = theme;
    document.documentElement.setAttribute('data-theme', theme);
    const label = document.getElementById('theme-toggle-label');
    if (label) {
        label.textContent = theme === 'dark' ? 'Tema Terang' : 'Tema Gelap';
    }
    if (persist) {
        try {
            localStorage.setItem('diskpurge_theme', theme);
        } catch (_) {}
    }
}

function initEventListeners() {
    document.getElementById('btn-theme-toggle').addEventListener('click', () => {
        applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });

    document.querySelectorAll('.nav-mode-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            switchView(btn.getAttribute('data-view'));
        });
    });

    // Main scan, recycle bin, elevation, mobile navigation
    document.getElementById('btn-scan-main').addEventListener('click', () => runScan());
    document.getElementById('btn-scan-mobile').addEventListener('click', () => runScan());
    document.getElementById('btn-scan-empty').addEventListener('click', () => runScan());
    document.getElementById('btn-empty-recycle').addEventListener('click', () => emptyRecycleBin('ALL'));
    document.getElementById('btn-quick-empty-rb').addEventListener('click', () => emptyRecycleBin(state.activeDrive));
    document.getElementById('btn-empty-all-rb').addEventListener('click', () => emptyRecycleBin('ALL'));
    document.getElementById('btn-elevate-admin').addEventListener('click', () => elevateToAdmin());
    document.getElementById('btn-banner-elevate').addEventListener('click', () => elevateToAdmin());
    document.getElementById('btn-refresh-status').addEventListener('click', () => fetchDiskStatus(true));

    document.getElementById('btn-mobile-menu').addEventListener('click', () => toggleMobileSidebar(true));
    document.getElementById('btn-sidebar-close').addEventListener('click', () => toggleMobileSidebar(false, true));
    document.getElementById('sidebar-backdrop').addEventListener('click', () => toggleMobileSidebar(false));

    document.getElementById('scan-drive-scope').addEventListener('change', (e) => {
        state.scanDriveScope = e.target.value || 'ALL';
    });
    document.getElementById('chk-include-hidden').addEventListener('change', (e) => {
        state.includeHidden = !!e.target.checked;
    });

    // Category filter tabs
    const catTabs = document.querySelectorAll('.cat-tab');
    catTabs.forEach(tab => {
        tab.addEventListener('click', () => {
            catTabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            state.activeCategoryTab = tab.getAttribute('data-cat');
            renderCategories();
        });
    });

    // Search & View 1 filters
    document.getElementById('filter-search-input').addEventListener('input', (e) => {
        state.searchQuery = e.target.value.toLowerCase().trim();
        renderCategories();
    });
    document.getElementById('select-safety-filter').addEventListener('change', (e) => {
        state.safetyFilter = e.target.value;
        syncIntelStripHighlight();
        renderCategories();
    });
    document.getElementById('select-usage-filter').addEventListener('change', (e) => {
        state.usageFilter = e.target.value;
        renderCategories();
    });
    document.getElementById('select-sort-by').addEventListener('change', (e) => {
        state.sortBy = e.target.value;
        renderCategories();
    });

    const checkSizeSelect = document.getElementById('select-check-by-size');
    checkSizeSelect.addEventListener('change', (e) => {
        const val = e.target.value;
        if (val) {
            handleSmartSelect(val);
            setTimeout(() => { checkSizeSelect.value = ''; }, 200);
        }
    });

    document.getElementById('btn-export-scan-csv').addEventListener('click', () => exportScanReport('csv'));
    document.getElementById('btn-export-scan-json').addEventListener('click', () => exportScanReport('json'));
    document.getElementById('btn-select-all').addEventListener('click', () => selectAllVisibleItems(true));
    document.getElementById('btn-deselect-all').addEventListener('click', () => selectAllVisibleItems(false));
    document.getElementById('btn-sticky-deselect').addEventListener('click', () => selectAllVisibleItems(false));
    document.getElementById('btn-clean-selected').addEventListener('click', () => openConfirmModal('junk'));

    // Modal controls + Escape key
    document.getElementById('btn-modal-close').addEventListener('click', () => closeConfirmModal());
    document.getElementById('btn-modal-cancel').addEventListener('click', () => closeConfirmModal());
    document.getElementById('btn-modal-confirm').addEventListener('click', () => executeClean());
    document.getElementById('modal-dry-run-chk').addEventListener('change', () => updateModalConfirmLabel());
    document.querySelectorAll('input[name="modal-delete-mode"]').forEach(r => {
        r.addEventListener('change', () => updateModalConfirmLabel());
    });
    document.getElementById('confirm-modal').addEventListener('click', (e) => {
        if (e.target.id === 'confirm-modal') closeConfirmModal();
    });
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            const modal = document.getElementById('confirm-modal');
            if (modal && !modal.classList.contains('hidden')) {
                closeConfirmModal();
                return;
            }
            const sidebar = document.getElementById('app-sidebar');
            if (sidebar && sidebar.classList.contains('mobile-open')) {
                toggleMobileSidebar(false, true);
            }
        }
    });

    document.getElementById('btn-dismiss-results').addEventListener('click', () => {
        document.getElementById('results-banner').classList.add('hidden');
    });

    // Software & Startup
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

    // Large Files, Duplicates, Dependencies
    document.getElementById('btn-filter-large').addEventListener('click', () => fetchLargeFiles());
    document.getElementById('select-large-safety').addEventListener('change', () => fetchLargeFiles());
    document.getElementById('select-large-usage').addEventListener('change', () => fetchLargeFiles());
    document.getElementById('select-large-sort').addEventListener('change', () => renderLargeFilesTable());
    document.getElementById('btn-large-select-safe').addEventListener('click', () => selectSafeLargeFiles());
    document.getElementById('btn-large-delete-selected').addEventListener('click', () => openConfirmModal('large'));

    document.getElementById('btn-scan-duplicates').addEventListener('click', () => fetchDuplicates(true));
    document.getElementById('btn-dup-select-copies').addEventListener('click', () => selectDuplicateCopiesOnly(true));
    document.getElementById('btn-dup-delete-selected').addEventListener('click', () => openConfirmModal('duplicates'));

    document.getElementById('btn-scan-dependencies').addEventListener('click', () => fetchProjectDependencies(true));

    // Storage Analyzer & Drive Selectors
    document.getElementById('btn-refresh-storage').addEventListener('click', () => fetchStorageAnalyzer());
    document.getElementById('disk-drive-select').addEventListener('change', (e) => onDriveChanged(e.target.value));
    document.getElementById('storage-drive-select').addEventListener('change', (e) => onDriveChanged(e.target.value));
    document.getElementById('btn-drilldown-close').addEventListener('click', () => {
        document.getElementById('storage-drilldown-card').classList.add('hidden');
    });

    // System Tools & History
    document.getElementById('btn-scan-drivers').addEventListener('click', () => fetchDuplicateDrivers(true));
    document.getElementById('btn-clean-drivers').addEventListener('click', () => cleanDuplicateDrivers());
    document.getElementById('btn-analyze-winsxs').addEventListener('click', () => analyzeWinSxS());
    document.getElementById('btn-run-dism').addEventListener('click', () => runDismCleanup());
    document.getElementById('btn-hiber-off').addEventListener('click', () => setHibernation('off'));
    document.getElementById('btn-hiber-reduced').addEventListener('click', () => setHibernation('reduced'));
    document.getElementById('btn-launch-cleanmgr').addEventListener('click', () => launchCleanmgr());
    document.getElementById('btn-scan-shadow').addEventListener('click', () => fetchShadowCopies(true));
    document.getElementById('btn-clean-shadow').addEventListener('click', () => cleanOldestShadowCopy());
    document.getElementById('btn-scan-vhdx').addEventListener('click', () => fetchVhdxStores(true));
    document.getElementById('btn-export-hist-csv').addEventListener('click', () => downloadHistoryExport('csv'));
    document.getElementById('btn-export-hist-json').addEventListener('click', () => downloadHistoryExport('json'));
    document.getElementById('btn-refresh-history').addEventListener('click', () => fetchCleaningHistory(true));
    document.getElementById('btn-clear-history').addEventListener('click', () => clearCleaningHistory());
    document.getElementById('btn-wl-add').addEventListener('click', () => addManualWhitelist());
    document.getElementById('btn-wl-refresh').addEventListener('click', () => fetchWhitelist(true));
    document.getElementById('btn-wl-clear').addEventListener('click', () => clearWhitelistAll());
}

function toggleMobileSidebar(open, returnFocus = false) {
    const sidebar = document.getElementById('app-sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    const menuBtn = document.getElementById('btn-mobile-menu');
    if (!sidebar || !backdrop || !menuBtn) return;

    sidebar.classList.toggle('mobile-open', open);
    backdrop.classList.toggle('hidden', !open);
    menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) {
        const closeBtn = document.getElementById('btn-sidebar-close');
        if (closeBtn) closeBtn.focus();
    } else if (returnFocus) {
        menuBtn.focus();
    }
}

function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll('.nav-mode-btn').forEach(btn => {
        const isActive = btn.getAttribute('data-view') === viewName;
        btn.classList.toggle('active', isActive);
        if (isActive) btn.setAttribute('aria-current', 'page');
        else btn.removeAttribute('aria-current');
    });
    document.querySelectorAll('.view-panel').forEach(panel => {
        panel.classList.toggle('active', panel.id === `view-${viewName}`);
    });
    toggleMobileSidebar(false);

    if (viewName === 'storage_analyzer' && !state.storageData) {
        fetchStorageAnalyzer();
    } else if (viewName === 'files_cleanup') {
        if (state.filesSubTab === 'large' && !state.largeLoaded) fetchLargeFiles();
        else if (state.filesSubTab === 'duplicates' && !state.duplicatesLoaded) fetchDuplicates();
        else if (state.filesSubTab === 'dependencies' && !state.dependenciesLoaded) fetchProjectDependencies();
    } else if (viewName === 'software_analyzer' && !state.softwareLoaded) {
        fetchSoftwareAnalysis();
    } else if (viewName === 'system_tools') {
        fetchSystemToolsStatus();
        if (!state.whitelistLoaded) fetchWhitelist(false);
        if (state.systemSubTab === 'history' && !state.historyLoaded) fetchCleaningHistory();
        else if (state.systemSubTab === 'whitelist') fetchWhitelist(false);
    }
}

window.switchFilesSubTab = function(tabName) {
    state.filesSubTab = tabName;
    document.getElementById('btn-files-subtab-large').classList.toggle('active', tabName === 'large');
    document.getElementById('btn-files-subtab-duplicates').classList.toggle('active', tabName === 'duplicates');
    document.getElementById('btn-files-subtab-dependencies').classList.toggle('active', tabName === 'dependencies');
    document.getElementById('files-subview-large').classList.toggle('hidden', tabName !== 'large');
    document.getElementById('files-subview-duplicates').classList.toggle('hidden', tabName !== 'duplicates');
    document.getElementById('files-subview-dependencies').classList.toggle('hidden', tabName !== 'dependencies');

    if (tabName === 'large' && !state.largeLoaded) fetchLargeFiles();
    else if (tabName === 'duplicates' && !state.duplicatesLoaded) fetchDuplicates();
    else if (tabName === 'dependencies' && !state.dependenciesLoaded) fetchProjectDependencies();
};

window.switchSystemSubTab = function(tabName) {
    state.systemSubTab = tabName;
    document.getElementById('btn-sys-subtab-tools').classList.toggle('active', tabName === 'tools');
    document.getElementById('btn-sys-subtab-history').classList.toggle('active', tabName === 'history');
    document.getElementById('btn-sys-subtab-whitelist').classList.toggle('active', tabName === 'whitelist');
    document.getElementById('sys-subview-tools').classList.toggle('hidden', tabName !== 'tools');
    document.getElementById('sys-subview-history').classList.toggle('hidden', tabName !== 'history');
    document.getElementById('sys-subview-whitelist').classList.toggle('hidden', tabName !== 'whitelist');

    if (tabName === 'history') fetchCleaningHistory();
    else if (tabName === 'whitelist') fetchWhitelist();
};

window.quickFilterSafety = function(level) {
    const sel = document.getElementById('select-safety-filter');
    state.safetyFilter = (state.safetyFilter === level) ? 'all' : level;
    sel.value = state.safetyFilter;
    syncIntelStripHighlight();
    renderCategories();
};

window.quickFilterCategoryTab = function(catName) {
    const target = state.activeCategoryTab === catName ? 'all' : catName;
    state.activeCategoryTab = target;
    document.querySelectorAll('.cat-tab').forEach(t => {
        t.classList.toggle('active', t.getAttribute('data-cat') === target);
    });
    syncIntelStripHighlight();
    renderCategories();
};

function syncIntelStripHighlight() {
    document.querySelectorAll('.intel-chip').forEach(ch => ch.classList.remove('active-filter'));
    if (state.safetyFilter !== 'all') {
        const el = document.querySelector(`.intel-chip.${state.safetyFilter}`);
        if (el) el.classList.add('active-filter');
    }
    if (state.activeCategoryTab === 'hidden') {
        const el = document.querySelector('.intel-chip.hidden-items');
        if (el) el.classList.add('active-filter');
    }
}

function populateDriveSelectors(drives) {
    if (!Array.isArray(drives) || drives.length === 0) return;
    state.availableDrives = drives;

    const singleOpts = drives.map(d =>
        `<option value="${escapeHtml(d.drive)}">${escapeHtml(d.drive)} (${escapeHtml(d.label || 'Drive')}, Sisa ${d.free_gb} GB)</option>`
    ).join('');
    ['disk-drive-select', 'storage-drive-select'].forEach(id => {
        const el = document.getElementById(id);
        if (!el) return;
        const curr = state.activeDrive || 'C:';
        el.innerHTML = singleOpts;
        if (drives.some(d => d.drive === curr)) el.value = curr;
    });

    const scopeOpts = `<option value="ALL">Semua Disk (${drives.map(d => escapeHtml(d.drive)).join(', ')})</option>` + singleOpts;
    ['scan-drive-scope', 'select-large-drive', 'select-dup-drive', 'select-dep-drive'].forEach(id => {
        const el = document.getElementById(id);
        if (!el) return;
        const curr = el.value || 'ALL';
        el.innerHTML = scopeOpts;
        if (curr === 'ALL' || drives.some(d => d.drive === curr)) el.value = curr;
        else el.value = 'ALL';
    });

    renderMultiDriveStrip(drives);
}

function renderMultiDriveStrip(drives) {
    const strip = document.getElementById('multi-drive-strip');
    if (!strip || !Array.isArray(drives) || drives.length === 0) return;

    const statusMap = { critical: 'Kritis', warning: 'Waspada', normal: 'Normal' };
    strip.innerHTML = drives.map(d => {
        const drv = d.drive || 'C:';
        const isActive = drv === (state.activeDrive || 'C:');
        const pct = Math.min(Number(d.percent_used || 0), 100);
        return `
            <button type="button" class="drive-chip-card ${isActive ? 'active' : ''}" data-drive="${escapeHtml(drv)}" onclick="onDriveChanged('${escapeHtml(drv)}')">
                <div class="drive-chip-head">
                    <span>${escapeHtml(drv)}</span>
                    <span>${pct}%</span>
                </div>
                <div class="drive-chip-bar">
                    <div class="drive-chip-fill ${escapeHtml(d.status || 'normal')}" style="width: ${pct}%;"></div>
                </div>
                <div class="drive-chip-free">Sisa ${d.free_gb} GB (${statusMap[d.status] || 'Normal'})</div>
            </button>
        `;
    }).join('');
}

window.onDriveChanged = onDriveChanged;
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
                showToast(`Status kapasitas Disk ${data.disk?.drive || targetDrive} diperbarui.`, 'info');
            }
        }
    } catch (err) {
        console.error('Gagal mengambil status disk:', err);
    }
}

function updateDiskUI(disk, rb, isAdmin) {
    if (!disk) return;
    state.disk = disk;
    state.recycleBin = rb;
    state.isAdmin = !!isAdmin;
    const drv = disk.drive || 'C:';

    const titleEl = document.getElementById('disk-card-title');
    if (titleEl) titleEl.textContent = `Kapasitas Semua Disk (${drv})`;

    const adminBadge = document.getElementById('admin-status-badge');
    const adminText = document.getElementById('admin-badge-text');
    const elevateBtn = document.getElementById('btn-elevate-admin');
    const mobileAdminTag = document.getElementById('mobile-admin-tag');
    const callout = document.getElementById('admin-callout-banner');

    if (state.isAdmin) {
        adminBadge.className = 'admin-card elevated';
        adminText.textContent = 'Administrator Aktif';
        elevateBtn.classList.add('hidden');
        if (mobileAdminTag) {
            mobileAdminTag.className = 'mobile-admin-tag elevated';
            mobileAdminTag.textContent = 'Admin';
        }
        if (callout) callout.classList.add('hidden');
    } else {
        adminBadge.className = 'admin-card standard';
        adminText.textContent = 'Mode Standar';
        elevateBtn.classList.remove('hidden');
        if (mobileAdminTag) {
            mobileAdminTag.className = 'mobile-admin-tag';
            mobileAdminTag.textContent = 'Standar';
        }
        if (callout) callout.classList.remove('hidden');
    }

    const statusMap = { critical: 'Kritis', warning: 'Waspada', normal: 'Normal' };
    const statusWord = statusMap[disk.status] || 'Normal';
    if (state.availableDrives.length > 0) {
        renderMultiDriveStrip(state.availableDrives);
    }

    const badge = document.getElementById('disk-status-badge');
    badge.className = `badge badge-${disk.status === 'normal' ? 'neutral' : 'danger'}`;
    badge.textContent = statusWord;

    const fill = document.getElementById('disk-meter-fill');
    fill.style.width = `${Math.min(disk.percent_used, 100)}%`;
    fill.className = `disk-meter-fill ${disk.status}`;

    document.getElementById('disk-used-text').textContent = `Terpakai: ${disk.used_gb} GB`;
    document.getElementById('disk-pct-text').textContent = `${disk.percent_used}%`;
    document.getElementById('disk-free-text').textContent = `Sisa: ${disk.free_gb} GB`;

    document.getElementById('disk-total-val').textContent = `${disk.total_gb} GB`;
    document.getElementById('disk-used-val').textContent = `${disk.used_gb} GB`;
    document.getElementById('disk-free-val').textContent = `${disk.free_gb} GB`;

    if (rb) {
        document.getElementById('rb-size-val').textContent = rb.size_formatted || '0 B';
        document.getElementById('rb-count-val').textContent = `${rb.items} item di Drive ${rb.drive || drv}`;
    }
}

// =========================================================================
// VIEW 1: Multi-Disk & Hidden Junk Scanner
// =========================================================================

async function runScan(options = {}) {
    if (state.isScanning) return;
    state.isScanning = true;

    const {
        autoSwitch = true,
        silentToast = false,
        toastLabel = 'Pemindaian',
    } = options;

    if (autoSwitch && state.activeView !== 'junk_cleaner') {
        switchView('junk_cleaner');
    }

    const driveScope = document.getElementById('scan-drive-scope').value || 'ALL';
    const includeHidden = !!document.getElementById('chk-include-hidden').checked;
    state.scanDriveScope = driveScope;
    state.includeHidden = includeHidden;

    const fillEl = document.getElementById('scan-progress-fill');
    const pctEl = document.getElementById('scan-progress-pct');
    const statusTextEl = document.getElementById('scanner-status-text');
    fillEl.style.width = '3%';
    pctEl.textContent = '0%';
    statusTextEl.textContent = 'Memulai pemindaian lintas disk dan file tersembunyi...';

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
                body: JSON.stringify({ include_large: false, drive: driveScope, include_hidden: includeHidden }),
            });
            const startJson = await startRes.json();
            if (startRes.ok && (startJson.status === 'started' || startJson.status === 'running')) {
                while (true) {
                    await new Promise(r => setTimeout(r, 220));
                    const stRes = await fetch('/api/scan/status');
                    const st = await stRes.json();
                    const pct = st.progress_pct || 0;
                    fillEl.style.width = `${Math.max(4, pct)}%`;
                    pctEl.textContent = `${pct}%`;
                    if (st.current_target) {
                        statusTextEl.textContent = st.total_targets > 0
                            ? `Memindai (${st.scanned_count}/${st.total_targets}): ${st.current_target} | Terkumpul ${st.found_formatted || '0 B'}`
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
            const res = await fetch(`/api/scan?include_large=false&drive=${encodeURIComponent(driveScope)}&include_hidden=${includeHidden}`);
            data = await res.json();
        }

        state.categories = data.categories || {};
        state.safetyBreakdown = data.safety_breakdown || null;
        state.usageBreakdown = data.usage_breakdown || null;
        state.hasScanned = true;
        state.selectedPaths.clear();
        state.selectedBytes = 0;

        autoSelectSafeItems(true);

        document.getElementById('junk-total-size').textContent = data.total_junk_formatted || '0 B';
        document.getElementById('junk-total-files').textContent = (data.total_junk_files || 0).toLocaleString();
        document.getElementById('junk-hidden-summary').textContent = `${data.hidden_formatted || '0 B'} tersembunyi`;
        document.getElementById('junk-admin-summary').textContent = `${data.admin_required_formatted || '0 B'} butuh Admin`;
        document.getElementById('scan-time-badge').textContent = `Selesai (${data.scan_duration_sec}s)`;

        const drivesText = Array.isArray(data.drives_scanned) ? data.drives_scanned.join(', ') : driveScope;
        document.getElementById('potential-gain-text').textContent =
            `Disk dipindai: ${drivesText} | Potensi ruang bebas: ${data.total_junk_formatted || '0 B'}`;

        updateIntelSummaryStrip(data.safety_breakdown, data.hidden_bytes || 0);
        renderDriveBreakdown(state.categories);
        renderCategories();

        const expCsvBtn = document.getElementById('btn-export-scan-csv');
        const expJsonBtn = document.getElementById('btn-export-scan-json');
        const hasCats = Object.keys(state.categories).length > 0;
        if (expCsvBtn) expCsvBtn.disabled = !hasCats;
        if (expJsonBtn) expJsonBtn.disabled = !hasCats;

        if (!silentToast) {
            showToast(`${toastLabel} selesai (${data.scan_duration_sec}s): ${data.total_junk_formatted} ditemukan.`, 'success');
        }
    } catch (err) {
        console.error('Scan error:', err);
        showToast('Gagal melakukan pemindaian: ' + err.message, 'error');
    } finally {
        state.isScanning = false;
        document.getElementById('scanning-banner').classList.add('hidden');
        document.getElementById('btn-scan-main').disabled = false;
        document.getElementById('scan-btn-label').textContent = 'Pindai Semua Disk';
    }
}

function renderDriveBreakdown(categories) {
    const box = document.getElementById('scan-drive-breakdown');
    const barsEl = document.getElementById('scan-drive-breakdown-bars');
    if (!box || !barsEl) return;

    const perDrive = {};
    for (const cat of Object.values(categories || {})) {
        const sub = cat.subfolder_summary || [];
        let attributed = false;
        if (cat.drive === 'Multi' && sub.length > 0) {
            for (const sf of sub) {
                const m = String(sf.name || '').match(/^Drive\s+([A-Z]:)$/i);
                if (m) {
                    const dl = m[1].toUpperCase();
                    perDrive[dl] = (perDrive[dl] || 0) + (sf.size_bytes || 0);
                    attributed = true;
                }
            }
        }
        if (!attributed) {
            const drv = (cat.drive && cat.drive !== 'Multi') ? cat.drive : 'C:';
            perDrive[drv] = (perDrive[drv] || 0) + (cat.total_bytes || 0);
        }
    }

    const sorted = Object.entries(perDrive).filter(([, b]) => b > 0).sort((a, b) => b[1] - a[1]);
    if (sorted.length === 0) {
        box.classList.add('hidden');
        barsEl.innerHTML = '';
        return;
    }

    box.classList.remove('hidden');
    barsEl.innerHTML = sorted.map(([drv, bytes]) => `
        <button type="button" class="drive-breakdown-chip" onclick="onDriveChanged('${escapeHtml(drv)}')">
            <strong>${escapeHtml(drv)}</strong>
            <span>${escapeHtml(formatBytes(bytes))}</span>
        </button>
    `).join('');
}

function updateIntelSummaryStrip(sb, hiddenBytes) {
    const strip = document.getElementById('intel-summary-strip');
    if (!sb) {
        strip.classList.add('hidden');
        return;
    }
    strip.classList.remove('hidden');
    document.getElementById('intel-very-safe-val').textContent =
        `${sb.very_safe?.size_formatted || '0 B'} (${sb.very_safe?.categories || 0} kategori)`;
    document.getElementById('intel-safe-val').textContent =
        `${sb.safe?.size_formatted || '0 B'} (${sb.safe?.categories || 0} kategori)`;
    document.getElementById('intel-caution-val').textContent =
        `${sb.caution?.size_formatted || '0 B'} (${sb.caution?.categories || 0} kategori)`;
    document.getElementById('intel-hidden-val').textContent = formatBytes(hiddenBytes || 0);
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
        showToast('Kategori Sangat Aman dipilih.', 'info');
        return;
    }
    if (criteria === 'safe_all') {
        for (const [, cat] of Object.entries(state.categories)) {
            if (cat.safety === 'very_safe' || cat.safety === 'safe') {
                for (const item of (cat.items || [])) {
                    state.selectedPaths.add(item.path);
                    count++;
                    bytes += item.size_bytes;
                }
            }
        }
        updateSelectedCounter();
        renderCategories();
        showToast(`Dipilih ${count.toLocaleString()} item Sangat Aman & Aman (${formatBytes(bytes)}).`, 'success');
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
        showToast(`Dipilih ${count.toLocaleString()} item Aman & Jarang Dipakai (${formatBytes(bytes)}).`, 'success');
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
        showToast(`Dipilih ${count.toLocaleString()} file >30 hari yang aman (${formatBytes(bytes)}).`, 'success');
        return;
    }

    let minBytes = 0;
    if (criteria === 'gt_50mb') minBytes = 50 * 1024 * 1024;
    else if (criteria === 'gt_10mb') minBytes = 10 * 1024 * 1024;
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
        showToast(`Dipilih ${count.toLocaleString()} file aman (${formatBytes(bytes)}).`, 'success');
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
        showToast('Semua item tampil dicentang.', 'info');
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
    const stickyBar = document.getElementById('sticky-selection-bar');
    const cleanBtn = document.getElementById('btn-clean-selected');
    const cleanText = document.getElementById('clean-selected-text');
    const pill = document.getElementById('selection-summary-pill');

    if (count > 0) {
        if (stickyBar) stickyBar.classList.remove('hidden');
        cleanBtn.disabled = false;
        cleanText.textContent = `Bersihkan (${count.toLocaleString()} | ${formatBytes(bytes)})`;
        pill.className = 'selection-pill has-selected';
        pill.textContent = `${count.toLocaleString()} item dipilih (${formatBytes(bytes)})`;
    } else {
        if (stickyBar) stickyBar.classList.add('hidden');
        cleanBtn.disabled = true;
        cleanText.textContent = 'Bersihkan Terpilih';
        pill.className = 'selection-pill';
        pill.textContent = '0 item dipilih (0 B)';
    }
}

function matchesUsageFilter(usageLevel, filterVal) {
    if (!filterVal || filterVal === 'all') return true;
    if (filterVal === 'dormant') return usageLevel === 'rare' || usageLevel === 'unused';
    return usageLevel === filterVal;
}

function categoryMatchesFilters(catId, cat) {
    const group = CATEGORY_GROUPS[catId] || cat.category || 'other';
    if (state.activeCategoryTab !== 'all') {
        if (state.activeCategoryTab === 'hidden') {
            if (group !== 'hidden' && !cat.is_hidden) return false;
        } else if (state.activeCategoryTab !== group) {
            return false;
        }
    }
    if (state.safetyFilter !== 'all' && cat.safety !== state.safetyFilter) return false;
    if (state.usageFilter !== 'all' && !matchesUsageFilter(cat.usage_level, state.usageFilter)) {
        const anyMatch = (cat.items || []).some(it => matchesUsageFilter(it.usage_level, state.usageFilter));
        if (!anyMatch) return false;
    }
    return true;
}

function getFilteredSortedItems(catId, cat) {
    let items = (cat.items || []).slice();
    if (state.usageFilter !== 'all' && !matchesUsageFilter(cat.usage_level, state.usageFilter)) {
        items = items.filter(it => matchesUsageFilter(it.usage_level, state.usageFilter));
    }
    if (state.searchQuery) {
        items = items.filter(it =>
            it.name.toLowerCase().includes(state.searchQuery) ||
            it.path.toLowerCase().includes(state.searchQuery) ||
            (it.drive && it.drive.toLowerCase().includes(state.searchQuery)) ||
            (it.extension && it.extension.toLowerCase().includes(state.searchQuery))
        );
    }

    const override = state.categorySortOverrides[catId];
    let sortCol = 'size';
    let sortDir = 'desc';
    if (override) {
        sortCol = override.col;
        sortDir = override.dir;
    } else if (state.sortBy === 'size_asc') { sortCol = 'size'; sortDir = 'asc'; }
    else if (state.sortBy === 'safety_desc') { sortCol = 'safety'; sortDir = 'desc'; }
    else if (state.sortBy === 'usage_asc') { sortCol = 'usage'; sortDir = 'asc'; }
    else if (state.sortBy === 'date_desc') { sortCol = 'date'; sortDir = 'desc'; }
    else if (state.sortBy === 'date_asc') { sortCol = 'date'; sortDir = 'asc'; }
    else if (state.sortBy === 'name_asc') { sortCol = 'name'; sortDir = 'asc'; }

    items.sort((a, b) => {
        if (sortCol === 'size') return sortDir === 'asc' ? a.size_bytes - b.size_bytes : b.size_bytes - a.size_bytes;
        if (sortCol === 'safety') {
            const d = (b.safety_rank || 0) - (a.safety_rank || 0);
            return sortDir === 'asc' ? -d : d;
        }
        if (sortCol === 'usage') {
            const d = (a.usage_rank || 0) - (b.usage_rank || 0);
            return sortDir === 'asc' ? (d || (b.size_bytes - a.size_bytes)) : (-d || (b.size_bytes - a.size_bytes));
        }
        if (sortCol === 'date') {
            return sortDir === 'asc'
                ? (a.modified_timestamp || 0) - (b.modified_timestamp || 0)
                : (b.modified_timestamp || 0) - (a.modified_timestamp || 0);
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
        state.categorySortOverrides[catId] = { col, dir: current.dir === 'desc' ? 'asc' : 'desc' };
    } else {
        state.categorySortOverrides[catId] = { col, dir: (col === 'name' || col === 'usage') ? 'asc' : 'desc' };
    }
    renderCategories();
};

function renderCategories() {
    const container = document.getElementById('categories-container');
    const emptyState = document.getElementById('empty-state');

    const catEntries = Object.entries(state.categories);
    if (catEntries.length === 0) {
        container.classList.add('hidden');
        const heading = emptyState.querySelector('h3');
        const desc = emptyState.querySelector('p');
        const scanBtn = document.getElementById('btn-scan-empty');
        if (state.hasScanned) {
            if (heading) heading.textContent = 'Semua Bersih: Tidak Ada Sisa Sampah';
            if (desc) desc.textContent = 'Pemindaian terbaru pada cakupan disk ini tidak menemukan sisa cache atau file sampah.';
            if (scanBtn) scanBtn.textContent = 'Pindai Ulang Disk';
        } else {
            if (heading) heading.textContent = 'Siap Memindai Sampah di Semua Disk';
            if (desc) desc.innerHTML = 'Klik <strong>Pindai Semua Disk</strong> untuk memeriksa cache sistem Windows, folder tersembunyi, Recycle Bin per drive, cache browser, dan cache developer. File sistem inti Windows tetap dilindungi.';
            if (scanBtn) scanBtn.textContent = 'Mulai Pemindaian';
        }
        emptyState.classList.remove('hidden');
        return;
    }

    container.classList.remove('hidden');
    emptyState.classList.add('hidden');
    container.innerHTML = '';

    catEntries.sort(([, a], [, b]) => {
        if (state.sortBy === 'size_asc') return a.total_bytes - b.total_bytes;
        if (state.sortBy === 'safety_desc') return ((b.safety_rank || 0) - (a.safety_rank || 0)) || (b.total_bytes - a.total_bytes);
        if (state.sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (b.total_bytes - a.total_bytes);
        if (state.sortBy === 'name_asc') return a.name.localeCompare(b.name);
        return b.total_bytes - a.total_bytes;
    });

    let renderedCount = 0;

    for (const [catId, cat] of catEntries) {
        if (!categoryMatchesFilters(catId, cat)) continue;
        const filteredItems = getFilteredSortedItems(catId, cat);
        if (filteredItems.length === 0 && state.searchQuery) continue;

        renderedCount++;
        const safetyClass = cat.safety || 'safe';
        const safetyLabel = cat.safety_label || 'Aman';
        const usageClass = cat.usage_level || 'unused';
        const usageLabel = cat.usage_label || 'Tidak diketahui';
        const allSelected = filteredItems.length > 0 && filteredItems.every(i => state.selectedPaths.has(i.path));
        const isExpanded = state.expandedCategories.has(catId);

        const override = state.categorySortOverrides[catId];
        const activeCol = override ? override.col : (state.sortBy.startsWith('date') ? 'date' : (state.sortBy.startsWith('name') ? 'name' : (state.sortBy.startsWith('safety') ? 'safety' : (state.sortBy.startsWith('usage') ? 'usage' : 'size'))));
        const activeDir = override ? override.dir : (state.sortBy.endsWith('_asc') ? 'asc' : 'desc');
        const ind = (col) => activeCol === col ? (activeDir === 'desc' ? 'v' : '^') : '';
        const hasPartialDormant = (cat.dormant_bytes || 0) > 0 && (cat.dormant_percent || 0) < 100 && !catId.startsWith('recycle_bin');

        const card = document.createElement('div');
        card.className = `cat-card ${isExpanded ? 'expanded' : ''}`;
        card.id = `cat-card-${catId}`;

        card.innerHTML = `
            <div class="cat-card-header">
                <div class="cat-header-left">
                    <label class="custom-chk">
                        <input type="checkbox" class="cat-master-chk" data-cat-id="${catId}" aria-label="Pilih kategori ${escapeHtml(cat.name)}" ${allSelected ? 'checked' : ''}>
                        <span class="chk-box"></span>
                    </label>
                    <button type="button" class="cat-toggle-btn" aria-expanded="${isExpanded ? 'true' : 'false'}">
                        <div class="cat-title-text">
                            <span>${escapeHtml(cat.name)}</span>
                            <span class="safety-pill ${safetyClass}">${escapeHtml(safetyLabel)}</span>
                            <span class="cat-meta-inline">
                                ${escapeHtml(cat.drive || 'C:')} &middot; ${escapeHtml(usageLabel)}${cat.is_hidden ? ' &middot; Tersembunyi' : ''}${cat.requires_admin ? ' &middot; Butuh Admin' : ''}
                            </span>
                        </div>
                        <div class="cat-desc-text">
                            ${escapeHtml(cat.description || '')}
                            ${cat.usage_detail ? ` &bull; ${escapeHtml(cat.usage_detail)}` : ''}
                        </div>
                    </button>
                </div>

                <div class="cat-header-right">
                    <span class="cat-files-pill">${cat.total_files.toLocaleString()} item</span>
                    <span class="cat-size-pill">${escapeHtml(cat.size_formatted)}</span>
                    ${hasPartialDormant ? `
                        <button type="button" class="btn btn-outline-cyan btn-xs" onclick="cleanSpecificCategory('${catId}', 30)">
                            Hapus &gt;30hr (${escapeHtml(cat.dormant_formatted)})
                        </button>
                    ` : ''}
                    <button type="button" class="btn btn-outline-danger btn-xs" onclick="cleanSpecificCategory('${catId}', 0)">
                        Bersihkan
                    </button>
                    <button type="button" class="action-icon-btn cat-chevron-btn" aria-label="Tampilkan rincian ${escapeHtml(cat.name)}" aria-expanded="${isExpanded ? 'true' : 'false'}">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="cat-chevron" aria-hidden="true">
                            <polyline points="6 9 12 15 18 9"></polyline>
                        </svg>
                    </button>
                </div>
            </div>

            <div class="cat-items-wrapper">
                <div class="cat-safety-banner">
                    <div><strong>Alasan Aman:</strong> ${escapeHtml(cat.safety_reason || '-')}</div>
                    <div><strong>Dampak:</strong> ${escapeHtml(cat.delete_impact || '-')}</div>
                </div>
                ${(cat.subfolder_summary && cat.subfolder_summary.length > 0) ? `
                    <div class="subfolder-chips-row">
                        <strong>Sub-folder / Drive terbesar:</strong>
                        ${cat.subfolder_summary.map(sf => `<span class="subfolder-chip">${escapeHtml(sf.name)}: ${escapeHtml(sf.size_formatted)}</span>`).join('')}
                    </div>
                ` : ''}
                <div class="table-scroll-wrap">
                    <table class="items-table">
                        <thead>
                            <tr>
                                <th style="width: 44px;">Pilih</th>
                                <th class="sortable ${activeCol === 'name' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'name')">
                                    Nama File &amp; Lokasi <span class="sort-indicator">${ind('name')}</span>
                                </th>
                                <th style="width: 72px;">Disk</th>
                                <th class="sortable ${activeCol === 'safety' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'safety')" style="width: 170px;">
                                    Keamanan <span class="sort-indicator">${ind('safety')}</span>
                                </th>
                                <th class="sortable ${activeCol === 'usage' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'usage')" style="width: 145px;">
                                    Umur <span class="sort-indicator">${ind('usage')}</span>
                                </th>
                                <th class="sortable ${activeCol === 'size' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'size')" style="width: 105px;">
                                    Ukuran <span class="sort-indicator">${ind('size')}</span>
                                </th>
                                <th class="sortable ${activeCol === 'date' ? 'active-sort' : ''}" onclick="toggleCategorySort('${catId}', 'date')" style="width: 130px;">
                                    Modifikasi <span class="sort-indicator">${ind('date')}</span>
                                </th>
                                <th style="width: 86px; text-align: right;">Aksi</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${filteredItems.map(item => `
                                <tr id="row-${encodePathId(item.path)}">
                                    <td>
                                        <label class="custom-chk">
                                            <input type="checkbox" class="item-chk" data-path="${encodeURIComponent(item.path)}" aria-label="Pilih ${escapeHtml(item.name)}" ${state.selectedPaths.has(item.path) ? 'checked' : ''}>
                                            <span class="chk-box"></span>
                                        </label>
                                    </td>
                                    <td>
                                        <div class="file-name-cell">
                                            <span class="file-ext-icon">${escapeHtml((item.extension || '').replace('.', '') || 'FILE')}</span>
                                            <div>
                                                <div class="file-meta-name">
                                                    ${escapeHtml(item.name)}
                                                    ${item.is_hidden ? '<span class="cat-meta-inline">&middot; Tersembunyi</span>' : ''}
                                                </div>
                                                <div class="file-meta-path">${escapeHtml(item.path)}</div>
                                            </div>
                                        </div>
                                    </td>
                                    <td class="mono-cell">${escapeHtml(item.drive || 'C:')}</td>
                                    <td>
                                        <span class="safety-pill ${item.safety || 'safe'}">${escapeHtml(item.safety_label || 'Aman')}</span>
                                        <div class="reason-subtext">${escapeHtml(item.recommendation_label || '')}</div>
                                    </td>
                                    <td>
                                        <div class="reason-subtext">${escapeHtml(item.usage_label || '-')}</div>
                                        <div class="reason-subtext">${escapeHtml(item.age_label || '')}</div>
                                    </td>
                                    <td class="file-size-cell">${escapeHtml(item.size_formatted)}</td>
                                    <td class="reason-subtext">${escapeHtml(item.modified_date || '-')}</td>
                                    <td>
                                        <div class="file-actions-cell">
                                            <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(item.path)}" onclick="openInExplorerEncoded(this)" aria-label="Buka ${escapeHtml(item.name)} di Explorer">
                                                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                                    <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                                </svg>
                                            </button>
                                            <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(item.path)}" onclick="addToWhitelistEncoded(this, 'junk')" aria-label="Kecualikan ${escapeHtml(item.name)} dari penghapusan" title="Abaikan (Whitelist)">
                                                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                                                </svg>
                                            </button>
                                            <button type="button" class="action-icon-btn delete-icon" data-path="${encodeURIComponent(item.path)}" onclick="deleteSingleFileEncoded(this, 'junk')" aria-label="Hapus ${escapeHtml(item.name)}">
                                                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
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
            </div>
        `;

        const toggleAccordion = () => {
            const exp = card.classList.toggle('expanded');
            if (exp) state.expandedCategories.add(catId);
            else state.expandedCategories.delete(catId);
            card.querySelectorAll('.cat-toggle-btn, .cat-chevron-btn').forEach(b => b.setAttribute('aria-expanded', exp ? 'true' : 'false'));
        };
        card.querySelector('.cat-toggle-btn').addEventListener('click', toggleAccordion);
        card.querySelector('.cat-chevron-btn').addEventListener('click', toggleAccordion);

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
                const p = decodeURIComponent(e.target.getAttribute('data-path'));
                if (e.target.checked) state.selectedPaths.add(p);
                else state.selectedPaths.delete(p);
                masterChk.checked = filteredItems.every(i => state.selectedPaths.has(i.path));
                updateSelectedCounter();
            });
        });

        container.appendChild(card);
    }

    if (renderedCount === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <h3>Tidak Ada Item yang Cocok dengan Filter</h3>
                <p>Ubah filter kategori, tingkat keamanan, atau kata kunci pencarian untuk menampilkan hasil lain.</p>
            </div>
        `;
    }
}

// =========================================================================
// VIEW 2: Storage Analyzer (Multi-Drive + Drill-Down)
// =========================================================================

async function fetchStorageAnalyzer(drive = state.activeDrive) {
    const targetDrive = drive || 'C:';
    const rootContainer = document.getElementById('storage-root-list');
    const userContainer = document.getElementById('storage-user-list');
    const userCard = document.getElementById('storage-user-card');
    const rootTitle = document.getElementById('storage-root-title');

    if (rootTitle) rootTitle.textContent = `Folder Utama di Root Drive ${targetDrive}\\`;
    rootContainer.innerHTML = `<div class="loading-placeholder">Menganalisis folder di Drive ${escapeHtml(targetDrive)}\\...</div>`;
    userContainer.innerHTML = '<div class="loading-placeholder">Menganalisis folder profil pengguna...</div>';

    try {
        const res = await fetch(`/api/storage-analyzer?drive=${encodeURIComponent(targetDrive)}`);
        const data = await res.json();
        state.storageData = data;

        const renderList = (items, scale) => items.map(rf => `
            <div class="storage-bar-item">
                <div class="storage-bar-info">
                    <span class="storage-bar-name">
                        ${escapeHtml(rf.name)}
                        ${rf.is_hidden ? '<span class="tag-pill hidden-flag">Tersembunyi</span>' : ''}
                        <span class="safety-pill ${rf.safety || 'caution'}">${escapeHtml(rf.safety_label || '')}</span>
                    </span>
                    <div class="inline-controls">
                        <span class="storage-bar-size">${escapeHtml(rf.size_formatted)} (${rf.percent_of_used}%)</span>
                        <button type="button" class="btn btn-xs btn-secondary" data-path="${encodeURIComponent(rf.path)}" onclick="inspectStorageEncoded(this)">
                            Telusuri
                        </button>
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
        if (userCard) userCard.classList.toggle('hidden', userItems.length === 0);
        if (userItems.length > 0) userContainer.innerHTML = renderList(userItems, 2.0);
    } catch (err) {
        rootContainer.innerHTML = `<div class="loading-placeholder">Gagal menganalisis: ${escapeHtml(err.message)}</div>`;
        userContainer.innerHTML = '<div class="loading-placeholder">Gagal menganalisis.</div>';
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
    listEl.innerHTML = `<div class="loading-placeholder">Menghitung isi <code>${escapeHtml(targetPath)}</code>...</div>`;
    card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    try {
        const res = await fetch(`/api/storage-analyzer/inspect?path=${encodeURIComponent(targetPath)}`);
        const data = await res.json();
        if (data.status !== 'success') {
            listEl.innerHTML = `<div class="loading-placeholder">${escapeHtml(data.message || 'Gagal membuka folder.')}</div>`;
            return;
        }

        bcEl.innerHTML = (data.breadcrumbs || []).map((b, i) => `
            ${i > 0 ? '<span class="reason-subtext">/</span>' : ''}
            <button type="button" class="breadcrumb-btn" data-path="${encodeURIComponent(b.path)}" onclick="inspectStorageEncoded(this)">${escapeHtml(b.name)}</button>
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
            listEl.innerHTML = '<div class="loading-placeholder">Folder kosong atau tidak dapat diakses.</div>';
            return;
        }

        listEl.innerHTML = items.map(item => `
            <div class="storage-bar-item">
                <div class="storage-bar-info">
                    <span class="storage-bar-name">
                        ${escapeHtml(item.name)}
                        ${item.is_hidden ? '<span class="tag-pill hidden-flag">Tersembunyi</span>' : ''}
                        <span class="safety-pill ${item.safety}">${escapeHtml(item.safety_label)}</span>
                        <span class="usage-pill ${item.usage_level}">${escapeHtml(item.age_label)}</span>
                    </span>
                    <div class="inline-controls">
                        <span class="storage-bar-size">${escapeHtml(item.size_formatted)} (${item.percent_of_parent}%)</span>
                        ${item.is_dir ? `<button type="button" class="btn btn-xs btn-secondary" data-path="${encodeURIComponent(item.path)}" onclick="inspectStorageEncoded(this)">Buka</button>` : ''}
                        <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(item.path)}" onclick="openInExplorerEncoded(this)" aria-label="Buka ${escapeHtml(item.name)} di Explorer">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                            </svg>
                        </button>
                    </div>
                </div>
                <div class="storage-bar-track">
                    <div class="storage-bar-fill" style="width: ${Math.min(item.percent_of_parent, 100)}%;"></div>
                </div>
                <div class="reason-subtext"><code>${escapeHtml(item.path)}</code> &bull; ${escapeHtml(item.description || '')}</div>
            </div>
        `).join('');
    } catch (err) {
        listEl.innerHTML = `<div class="loading-placeholder">Gagal menelusuri: ${escapeHtml(err.message)}</div>`;
    }
}

// =========================================================================
// VIEW 3: Large Files, Duplicates & Dependencies
// =========================================================================

async function fetchLargeFiles() {
    const drive = document.getElementById('select-large-drive').value || 'ALL';
    const minSize = document.getElementById('select-large-size').value;
    const filterType = document.getElementById('select-large-type').value;
    const safety = document.getElementById('select-large-safety').value;
    const usage = document.getElementById('select-large-usage').value;
    const includeHidden = !!document.getElementById('chk-large-hidden').checked;
    const tableWrap = document.getElementById('large-table-wrap');

    tableWrap.innerHTML = '<div class="loading-placeholder">Memindai file besar di disk yang dipilih...</div>';

    try {
        const res = await fetch(
            `/api/scan-large?min_large=${minSize}&filter_type=${filterType}&safety=${safety}&usage=${usage}&drive=${encodeURIComponent(drive)}&include_hidden=${includeHidden}`
        );
        const data = await res.json();
        const result = data.result || {};
        state.largeFiles = result.items || [];
        state.largeLoaded = true;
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
        tableWrap.innerHTML = '<div class="loading-placeholder">Tidak ada file besar yang cocok dengan kriteria filter.</div>';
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
                    <th style="width: 44px;">Pilih</th>
                    <th>Nama File &amp; Lokasi</th>
                    <th style="width: 72px;">Disk</th>
                    <th style="width: 210px;">Status Keamanan</th>
                    <th style="width: 145px;">Umur / Pemakaian</th>
                    <th style="width: 105px;">Ukuran</th>
                    <th style="width: 130px;">Modifikasi</th>
                    <th style="width: 86px; text-align: right;">Aksi</th>
                </tr>
            </thead>
            <tbody>
                ${sorted.map(lf => `
                    <tr id="row-large-${encodePathId(lf.path)}">
                        <td>
                            <label class="custom-chk">
                                <input type="checkbox" class="large-chk" data-path="${encodeURIComponent(lf.path)}" aria-label="Pilih ${escapeHtml(lf.name)}" ${state.largeSelectedPaths.has(lf.path) ? 'checked' : ''}>
                                <span class="chk-box"></span>
                            </label>
                        </td>
                        <td>
                            <div class="file-meta-name">
                                ${escapeHtml(lf.name)}
                                ${lf.is_hidden ? '<span class="cat-meta-inline">&middot; Tersembunyi</span>' : ''}
                            </div>
                            <div class="file-meta-path">${escapeHtml(lf.path)}</div>
                        </td>
                        <td class="mono-cell">${escapeHtml(lf.drive || 'C:')}</td>
                        <td>
                            <span class="safety-pill ${lf.safety}">${escapeHtml(lf.safety_label || lf.safety)}</span>
                            <div class="reason-subtext">${escapeHtml(lf.safety_reason || '')}</div>
                        </td>
                        <td>
                            <div class="reason-subtext">${escapeHtml(lf.usage_label || '-')}</div>
                            <div class="reason-subtext">${escapeHtml(lf.age_label || '-')}</div>
                        </td>
                        <td class="file-size-cell">${escapeHtml(lf.size_formatted)}</td>
                        <td class="reason-subtext">${escapeHtml(lf.modified_date || '-')}</td>
                        <td>
                            <div class="file-actions-cell">
                                <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(lf.path)}" onclick="openInExplorerEncoded(this)" aria-label="Buka ${escapeHtml(lf.name)} di Explorer">
                                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                        <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                    </svg>
                                </button>
                                <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(lf.path)}" onclick="addToWhitelistEncoded(this, 'large')" aria-label="Kecualikan ${escapeHtml(lf.name)} dari penghapusan" title="Abaikan (Whitelist)">
                                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                                    </svg>
                                </button>
                                <button type="button" class="action-icon-btn delete-icon" data-path="${encodeURIComponent(lf.path)}" onclick="deleteSingleFileEncoded(this, 'large')" aria-label="Hapus ${escapeHtml(lf.name)}">
                                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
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
        showToast(`Dipilih ${state.largeSelectedPaths.size} file aman (${formatBytes(bytes)}).`, 'success');
    } else {
        showToast('Tidak ada file Sangat Aman atau Aman pada hasil filter saat ini.', 'info');
    }
}

function updateLargeSelectedCounter() {
    const btn = document.getElementById('btn-large-delete-selected');
    document.getElementById('large-selected-count').textContent = state.largeSelectedPaths.size;
    btn.disabled = state.largeSelectedPaths.size === 0;
}

async function fetchDuplicates(forceMsg = false) {
    const drive = document.getElementById('select-dup-drive').value || 'ALL';
    const minMb = document.getElementById('select-dup-min-size').value;
    const includeHidden = !!document.getElementById('chk-dup-hidden').checked;
    const container = document.getElementById('duplicates-container');
    container.innerHTML = '<div class="loading-placeholder">Memindai file duplikat 3 tahap (Ukuran -> Partial Hash -> SHA-256)...</div>';

    try {
        const res = await fetch(`/api/scan-duplicates?min_mb=${minMb}&drive=${encodeURIComponent(drive)}&include_hidden=${includeHidden}`);
        const data = await res.json();
        state.duplicateGroups = data.groups || [];
        state.duplicatesLoaded = true;

        document.getElementById('dup-stat-groups').textContent = (data.total_groups || 0).toLocaleString();
        document.getElementById('dup-stat-copies').textContent = (data.total_duplicate_files || 0).toLocaleString();
        document.getElementById('dup-stat-reclaim').textContent = data.reclaimable_formatted || '0 B';
        document.getElementById('dup-stat-scanned').textContent =
            `${(data.total_scanned_files || 0).toLocaleString()} file diperiksa (${data.scan_duration_sec}s)`;

        selectDuplicateCopiesOnly(false);
        if (forceMsg) {
            showToast(`Ditemukan ${data.total_groups} grup duplikat (${data.reclaimable_formatted}).`, 'success');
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
        showToast(`Dipilih ${state.duplicateSelectedPaths.size} salinan duplikat (${formatBytes(bytes)}).`, 'info');
    }
}

function updateDuplicateSelectedCounter() {
    const btn = document.getElementById('btn-dup-delete-selected');
    document.getElementById('dup-selected-count').textContent = state.duplicateSelectedPaths.size;
    btn.disabled = state.duplicateSelectedPaths.size === 0;
}

function renderDuplicates() {
    const container = document.getElementById('duplicates-container');
    if (state.duplicateGroups.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <h3>Tidak Ada File Duplikat Ditemukan</h3>
                <p>Tidak ditemukan file kembar identik di atas batas ukuran yang dipilih.</p>
            </div>
        `;
        return;
    }

    container.innerHTML = state.duplicateGroups.map(grp => `
        <div class="dup-group-card">
            <div class="dup-group-header">
                <div class="inline-controls">
                    <strong>${escapeHtml(grp.primary_name)}</strong>
                    <span class="dup-hash-tag">SHA-256: ${escapeHtml(grp.sha256_short)}</span>
                    <span class="cat-files-pill">${grp.count} salinan &times; ${escapeHtml(grp.size_formatted)}</span>
                </div>
                <span class="safety-pill safe">Potensi Hemat: ${escapeHtml(grp.wasted_formatted)}</span>
            </div>
            <div class="table-scroll-wrap">
                <table class="items-table">
                    <thead>
                        <tr>
                            <th style="width: 44px;">Pilih</th>
                            <th>Nama File &amp; Lokasi</th>
                            <th style="width: 72px;">Disk</th>
                            <th style="width: 210px;">Status</th>
                            <th style="width: 105px;">Ukuran</th>
                            <th style="width: 130px;">Modifikasi</th>
                            <th style="width: 70px; text-align: right;">Buka</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${(grp.files || []).map(f => `
                            <tr>
                                <td>
                                    <label class="custom-chk">
                                        <input type="checkbox" class="dup-chk" data-path="${encodeURIComponent(f.path)}" aria-label="Pilih ${escapeHtml(f.name)}" ${state.duplicateSelectedPaths.has(f.path) ? 'checked' : ''}>
                                        <span class="chk-box"></span>
                                    </label>
                                </td>
                                <td>
                                    <div class="file-meta-name">
                                        ${escapeHtml(f.name)}
                                        ${f.is_hidden ? '<span class="cat-meta-inline">&middot; Tersembunyi</span>' : ''}
                                    </div>
                                    <div class="file-meta-path">${escapeHtml(f.path)}</div>
                                </td>
                                <td class="mono-cell">${escapeHtml(f.drive || 'C:')}</td>
                                <td>
                                    <span class="safety-pill ${f.is_keep_recommended ? 'very_safe' : 'safe'}">${escapeHtml(f.safety_label)}</span>
                                    <div class="reason-subtext">${escapeHtml(f.safety_reason)}</div>
                                </td>
                                <td class="file-size-cell">${escapeHtml(f.size_formatted)}</td>
                                <td class="reason-subtext">${escapeHtml(f.modified_date || '-')}</td>
                                <td>
                                    <div class="file-actions-cell">
                                        <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(f.path)}" onclick="openInExplorerEncoded(this)" aria-label="Buka ${escapeHtml(f.name)} di Explorer">
                                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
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

async function fetchProjectDependencies(forceMsg = false) {
    const drive = document.getElementById('select-dep-drive').value || 'ALL';
    const tableWrap = document.getElementById('dependencies-table-wrap');
    const badge = document.getElementById('dep-count-badge');
    tableWrap.innerHTML = '<div class="loading-placeholder">Memindai folder node_modules dan .venv di disk yang dipilih...</div>';

    try {
        const res = await fetch(`/api/scan-dependencies?drive=${encodeURIComponent(drive)}`);
        const data = await res.json();
        state.dependencies = data.items || [];
        state.dependenciesLoaded = true;
        badge.textContent = `${data.total_items || 0} Folder (${data.size_formatted || '0 B'})`;

        if (state.dependencies.length === 0) {
            tableWrap.innerHTML = '<div class="loading-placeholder">Tidak ditemukan folder node_modules atau venv berukuran besar.</div>';
            return;
        }

        tableWrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th>Proyek &amp; Lokasi</th>
                        <th style="width: 72px;">Disk</th>
                        <th>Keamanan &amp; Rekomendasi</th>
                        <th style="width: 155px;">Aktivitas Proyek</th>
                        <th style="width: 105px;">Ukuran</th>
                        <th style="width: 86px; text-align: right;">Aksi</th>
                    </tr>
                </thead>
                <tbody>
                    ${state.dependencies.map(dep => `
                        <tr id="row-dep-${encodePathId(dep.path)}">
                            <td>
                                <strong>${escapeHtml(dep.project_name)}</strong>
                                <div class="reason-subtext">${escapeHtml(dep.dependency_type)}</div>
                                <div class="file-meta-path">${escapeHtml(dep.path)}</div>
                            </td>
                            <td class="mono-cell">${escapeHtml(dep.drive || 'C:')}</td>
                            <td>
                                <span class="safety-pill ${dep.safety}">${escapeHtml(dep.safety_label || dep.safety)}</span>
                                <div class="reason-subtext">${escapeHtml(dep.recommendation_label || '')} &middot; ${escapeHtml(dep.safety_reason || '')}</div>
                            </td>
                            <td>
                                <div class="reason-subtext">${escapeHtml(dep.usage_label || '-')}</div>
                                <div class="reason-subtext">Edit: ${escapeHtml(dep.age_label || '-')} (${escapeHtml(dep.modified_date || '-')})</div>
                            </td>
                            <td class="file-size-cell">${escapeHtml(dep.size_formatted)}</td>
                            <td>
                                <div class="file-actions-cell">
                                    <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(dep.path)}" onclick="openInExplorerEncoded(this)" aria-label="Buka folder ${escapeHtml(dep.project_name)} di Explorer">
                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                        </svg>
                                    </button>
                                    <button type="button" class="action-icon-btn delete-icon" data-path="${encodeURIComponent(dep.path)}" onclick="deleteSingleFileEncoded(this, 'dep')" aria-label="Hapus dependencies ${escapeHtml(dep.project_name)}">
                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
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
        if (forceMsg) showToast(`Ditemukan ${data.total_items} folder dependencies (${data.size_formatted}).`, 'success');
    } catch (err) {
        tableWrap.innerHTML = `<div class="loading-placeholder">Gagal memindai dependencies: ${escapeHtml(err.message)}</div>`;
    }
}

// =========================================================================
// VIEW 4: Software & Startup Analyzer
// =========================================================================

async function fetchSoftwareAnalysis(forceMsg = false) {
    const tableWrap = document.getElementById('software-table-wrap');
    tableWrap.innerHTML = '<div class="loading-placeholder">Menganalisis software terpasang dan telemetri pemakaian Windows...</div>';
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
            document.getElementById('sw-subtab-count').textContent = st.total_apps;
        }
        renderSoftwareTable();
        if (forceMsg) showToast(`Analisis ${state.softwareItems.length} software selesai (${data.scan_duration_sec}s).`, 'success');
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
    const sourceFilter = document.getElementById('sw-filter-source').value;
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
    if (driveFilter === 'C:') list = list.filter(sw => sw.on_drive_c);
    else if (driveFilter === 'non_c') list = list.filter(sw => !sw.on_drive_c);
    if (sourceFilter !== 'all') list = list.filter(sw => (sw.source || 'Registry (Win32)') === sourceFilter);
    if (safetyFilter !== 'all') list = list.filter(sw => sw.safety === safetyFilter);
    if (usageFilter !== 'all') list = list.filter(sw => matchesUsageFilter(sw.usage_level, usageFilter));

    list.sort((a, b) => {
        if (sortBy === 'safety_desc') return ((b.safety_rank || 0) - (a.safety_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'usage_desc') return ((b.usage_rank || 0) - (a.usage_rank || 0)) || (b.size_bytes - a.size_bytes);
        if (sortBy === 'name_asc') return a.display_name.localeCompare(b.display_name);
        return (b.size_bytes - a.size_bytes) || (b.safety_rank - a.safety_rank);
    });

    const sumBytes = list.reduce((acc, sw) => acc + (sw.size_bytes || 0), 0);
    badge.textContent = `${list.length} Software (${formatBytes(sumBytes)})`;

    if (list.length === 0) {
        tableWrap.innerHTML = '<div class="loading-placeholder">Tidak ada software yang cocok dengan filter tersebut.</div>';
        return;
    }

    tableWrap.innerHTML = `
        <table class="items-table">
            <thead>
                <tr>
                    <th>Nama Software &amp; Publisher</th>
                    <th style="width: 70px;">Drive</th>
                    <th style="width: 110px;">Ukuran</th>
                    <th style="width: 210px;">Frekuensi Pemakaian</th>
                    <th style="width: 235px;">Keamanan &amp; Rekomendasi</th>
                    <th style="width: 135px; text-align: right;">Aksi</th>
                </tr>
            </thead>
            <tbody>
                ${list.map(sw => `
                    <tr>
                        <td>
                            <div class="file-meta-name">
                                ${escapeHtml(sw.display_name)}
                                <span class="source-badge">${(sw.source || '').includes('Store') ? 'Store UWP' : 'Win32'}</span>
                            </div>
                            <div class="reason-subtext">
                                ${escapeHtml(sw.publisher)} &bull; v${escapeHtml(sw.version)}
                                ${sw.install_date !== '-' ? ` &bull; Instal: ${escapeHtml(sw.install_date)}` : ''}
                            </div>
                        </td>
                        <td><span class="drive-pill">${escapeHtml(sw.drive)}</span></td>
                        <td class="file-size-cell">${escapeHtml(sw.size_formatted)}</td>
                        <td>
                            <span class="usage-pill ${sw.usage_level}">${escapeHtml(sw.usage_label)}</span>
                            <div class="reason-subtext">${escapeHtml(sw.usage_detail || '-')}</div>
                        </td>
                        <td>
                            <span class="safety-pill ${sw.safety}">${escapeHtml(sw.safety_label)}</span>
                            <div class="reason-subtext">${escapeHtml(sw.safety_reason || '')}</div>
                        </td>
                        <td>
                            <div class="file-actions-cell">
                                ${sw.install_location ? `
                                    <button type="button" class="action-icon-btn" data-path="${encodeURIComponent(sw.install_location)}" onclick="openInExplorerEncoded(this)" aria-label="Buka folder ${escapeHtml(sw.display_name)}">
                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="action-svg" aria-hidden="true">
                                            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                                        </svg>
                                    </button>
                                ` : ''}
                                ${sw.safety === 'do_not_delete' ? `
                                    <span class="btn btn-xs btn-disabled-locked">Dilindungi</span>
                                ` : `
                                    <button type="button" class="btn btn-xs ${sw.safety === 'safe' ? 'btn-outline-cyan' : 'btn-secondary'}" onclick="openWindowsAppsSettings('${escapeHtml(sw.display_name).replace(/'/g, '')}')">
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
        showToast(appName ? `Membuka Windows Installed Apps: cari "${appName}" untuk uninstall resmi.` : 'Membuka Windows Installed Apps Settings...', 'info');
    } catch (_) {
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

    if (!isInstalled && !state.startupLoaded) fetchStartupAnalysis();
};

window.quickFilterStartup = function(statusVal, safetyVal) {
    document.getElementById('startup-filter-status').value = statusVal;
    document.getElementById('startup-filter-safety').value = safetyVal;
    renderStartupTable();
};

async function fetchStartupAnalysis(forceMsg = false) {
    const tableWrap = document.getElementById('startup-table-wrap');
    tableWrap.innerHTML = '<div class="loading-placeholder">Memindai Registry Run, Startup Folder, dan StartupApproved...</div>';
    try {
        const res = await fetch('/api/startup');
        const data = await res.json();
        state.startupItems = data.items || [];
        state.startupStats = data.stats || null;
        state.startupLoaded = true;

        if (state.startupStats) {
            const st = state.startupStats;
            document.getElementById('startup-stat-total').textContent = st.total_items;
            document.getElementById('startup-stat-scopes').textContent = `${st.hkcu_count} User / ${st.hklm_count} System`;
            document.getElementById('startup-stat-enabled').textContent = st.enabled_count;
            document.getElementById('startup-stat-disabled').textContent = st.disabled_count;
            document.getElementById('startup-stat-safe').textContent = st.safe_disable_count;
            document.getElementById('startup-stat-critical').textContent = st.critical_count;
            document.getElementById('startup-subtab-count').textContent = st.total_items;
        }
        renderStartupTable();
        if (forceMsg) showToast(`Analisis ${state.startupItems.length} program startup selesai (${data.scan_duration_sec}s).`, 'success');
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
            (it.command && it.command.toLowerCase().includes(query))
        );
    }
    if (statusFilter === 'enabled') list = list.filter(it => it.enabled);
    else if (statusFilter === 'disabled') list = list.filter(it => !it.enabled);
    if (safetyFilter !== 'all') list = list.filter(it => it.safety === safetyFilter);

    list.sort((a, b) => {
        if (sortBy === 'enabled_first') return (Number(b.enabled) - Number(a.enabled)) || ((b.safety_rank || 0) - (a.safety_rank || 0));
        if (sortBy === 'usage_asc') return ((a.usage_rank || 0) - (b.usage_rank || 0)) || (Number(b.enabled) - Number(a.enabled));
        if (sortBy === 'name_asc') return a.name.localeCompare(b.name);
        return (Number(b.enabled) - Number(a.enabled)) || ((b.safety_rank || 0) - (a.safety_rank || 0)) || a.name.localeCompare(b.name);
    });

    badge.textContent = `${list.length} Startup`;
    if (list.length === 0) {
        tableWrap.innerHTML = '<div class="loading-placeholder">Tidak ada item startup yang cocok dengan filter tersebut.</div>';
        return;
    }

    tableWrap.innerHTML = `
        <table class="items-table">
            <thead>
                <tr>
                    <th>Program &amp; Lokasi</th>
                    <th style="width: 120px;">Status Boot</th>
                    <th style="width: 195px;">Aktivitas</th>
                    <th style="width: 235px;">Keamanan &amp; Rekomendasi</th>
                    <th style="width: 145px; text-align: right;">Kontrol</th>
                </tr>
            </thead>
            <tbody>
                ${list.map(it => `
                    <tr>
                        <td>
                            <div class="file-meta-name">
                                ${escapeHtml(it.name)}
                                <span class="source-badge">${escapeHtml(it.scope)} &bull; ${escapeHtml(it.kind)}</span>
                            </div>
                            <div class="startup-cmd-text">${escapeHtml(it.command)}</div>
                            <div class="reason-subtext">${escapeHtml(it.location_label)}</div>
                        </td>
                        <td>
                            <span class="startup-status-pill ${it.enabled ? 'enabled' : 'disabled'}">
                                ${it.enabled ? 'Aktif Boot' : 'Nonaktif'}
                            </span>
                        </td>
                        <td>
                            <span class="usage-pill ${it.usage_level}">${escapeHtml(it.usage_label)}</span>
                            <div class="reason-subtext">${escapeHtml(it.usage_detail || '-')}</div>
                        </td>
                        <td>
                            <span class="safety-pill ${it.safety}">${escapeHtml(it.safety_label)}</span>
                            <div class="reason-subtext">${escapeHtml(it.safety_reason || '')}</div>
                        </td>
                        <td>
                            <div class="file-actions-cell">
                                ${it.safety === 'do_not_delete' ? `
                                    <span class="btn btn-xs btn-disabled-locked">Dilindungi</span>
                                ` : (it.can_toggle ? `
                                    <button type="button" class="btn btn-xs ${it.enabled ? 'btn-outline-cyan' : 'btn-secondary'}"
                                        data-name="${encodeURIComponent(it.name)}"
                                        data-kind="${encodeURIComponent(it.kind)}"
                                        data-enable="${it.enabled ? 'false' : 'true'}"
                                        onclick="toggleStartupItemEncoded(this)">
                                        ${it.enabled ? 'Nonaktifkan' : 'Aktifkan'}
                                    </button>
                                ` : `
                                    <button type="button" class="btn btn-xs btn-secondary" onclick="openWindowsStartupSettings()">Task Mgr</button>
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
    } catch (_) {
        showToast('Gagal membuka Windows Startup Settings.', 'error');
    }
}

// =========================================================================
// VIEW 5: System Tools (DriverStore, DISM, Hibernate, Cleanmgr) & History
// =========================================================================

async function fetchSystemToolsStatus() {
    try {
        const res = await fetch('/api/system-tools/status');
        const data = await res.json();
        const summary = data.summary;
        if (summary && summary.hibernation) {
            document.getElementById('hiber-status-val').textContent = summary.hibernation.enabled ? 'Aktif' : 'Nonaktif';
            document.getElementById('hiber-size-val').textContent = summary.hibernation.size_formatted;
        }
    } catch (err) {
        console.error('Gagal memuat status sistem:', err);
    }
}

async function fetchDuplicateDrivers(forceMsg = false) {
    const summaryEl = document.getElementById('driver-summary-text');
    const wrap = document.getElementById('drivers-table-wrap');
    const cleanBtn = document.getElementById('btn-clean-drivers');
    summaryEl.textContent = 'Memindai daftar driver pnputil dan FileRepository...';

    try {
        const res = await fetch('/api/system-tools/drivers');
        const data = await res.json();
        state.driverDuplicates = data.items || [];
        state.driverSelectedPublished = new Set(state.driverDuplicates.map(d => d.published_name));

        if (state.driverDuplicates.length === 0) {
            summaryEl.textContent = `Tidak ditemukan driver duplikat non-aktif (total ${data.total_oem_drivers || 0} paket OEM diperiksa dalam ${data.scan_duration_sec}s).`;
            wrap.classList.add('hidden');
            cleanBtn.disabled = true;
            return;
        }

        summaryEl.textContent = `Ditemukan ${data.removable_count} paket driver duplikat non-aktif (${data.total_formatted}) dalam ${data.scan_duration_sec}s.`;
        cleanBtn.disabled = false;
        wrap.classList.remove('hidden');
        wrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th style="width: 44px;">Pilih</th>
                        <th>Published INF</th>
                        <th>Original INF &amp; Provider</th>
                        <th>Versi</th>
                        <th>Pengganti Aktif</th>
                        <th style="width: 95px;">Ukuran</th>
                    </tr>
                </thead>
                <tbody>
                    ${state.driverDuplicates.map(d => `
                        <tr>
                            <td>
                                <label class="custom-chk">
                                    <input type="checkbox" class="drv-chk" data-pub="${escapeHtml(d.published_name)}" checked aria-label="Pilih ${escapeHtml(d.published_name)}">
                                    <span class="chk-box"></span>
                                </label>
                            </td>
                            <td class="file-meta-path">${escapeHtml(d.published_name)}</td>
                            <td>
                                <div class="file-meta-name">${escapeHtml(d.original_name)}</div>
                                <div class="reason-subtext">${escapeHtml(d.provider)} &bull; ${escapeHtml(d.class_name)}</div>
                            </td>
                            <td class="reason-subtext">${escapeHtml(d.version)}</td>
                            <td class="file-meta-path">${escapeHtml((d.active_counterparts || []).join(', '))}</td>
                            <td class="file-size-cell">${escapeHtml(d.size_formatted)}</td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        `;

        wrap.querySelectorAll('.drv-chk').forEach(chk => {
            chk.addEventListener('change', (e) => {
                const pub = e.target.getAttribute('data-pub');
                if (e.target.checked) state.driverSelectedPublished.add(pub);
                else state.driverSelectedPublished.delete(pub);
                cleanBtn.disabled = state.driverSelectedPublished.size === 0;
            });
        });

        if (forceMsg) showToast(`Ditemukan ${data.removable_count} paket driver duplikat (${data.total_formatted}).`, 'success');
    } catch (err) {
        summaryEl.textContent = `Gagal memindai driver: ${err.message}`;
    }
}

async function cleanDuplicateDrivers() {
    const pubs = Array.from(state.driverSelectedPublished);
    if (pubs.length === 0) return;
    if (!confirm(`Hapus ${pubs.length} paket driver duplikat non-aktif menggunakan pnputil? Driver yang sedang aktif tidak akan disentuh.`)) return;

    const btn = document.getElementById('btn-clean-drivers');
    const cWrap = document.getElementById('driver-console-wrap');
    const cOut = document.getElementById('driver-console-output');
    btn.disabled = true;
    cWrap.classList.remove('hidden');
    cOut.textContent = 'Menjalankan pnputil /delete-driver tanpa /force...';

    try {
        const res = await fetch('/api/system-tools/drivers/clean', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ published_names: pubs }),
        });
        const data = await res.json();
        cOut.textContent = (data.message || '') + '\n\n' + (data.details || []).join('\n');
        if (data.status === 'success') {
            showToast(data.message + ' Memindai ulang daftar driver...', 'success');
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, state.recycleBin, state.isAdmin);
            await rescanAfterDeletion('drivers');
        } else {
            showToast(data.message || 'Gagal menghapus driver.', 'error');
        }
    } catch (err) {
        cOut.textContent = `Error: ${err.message}`;
        showToast(err.message, 'error');
    } finally {
        btn.disabled = false;
    }
}

async function analyzeWinSxS() {
    const box = document.getElementById('winsxs-metrics-box');
    const consoleWrap = document.getElementById('dism-console-wrap');
    const consoleOutput = document.getElementById('dism-console-output');
    const btn = document.getElementById('btn-analyze-winsxs');

    btn.disabled = true;
    box.classList.remove('hidden');
    box.textContent = 'Menganalisis WinSxS (/AnalyzeComponentStore)...';

    try {
        const res = await fetch('/api/system-tools/winsxs-analyze');
        const data = await res.json();
        if (data.status === 'success') {
            const m = data.metrics || {};
            box.innerHTML = `
                <div class="hiber-status-row"><span>Ukuran Aktual Component Store</span><strong>${escapeHtml(m.actual_size || '-')}</strong></div>
                <div class="hiber-status-row"><span>Backups &amp; Disabled Features</span><strong>${escapeHtml(m.backups_size || '-')}</strong></div>
                <div class="hiber-status-row"><span>Cache &amp; Temporary Data</span><strong>${escapeHtml(m.cache_temp_size || '-')}</strong></div>
                <div class="hiber-status-row"><span>Paket Bisa Dibersihkan</span><strong>${escapeHtml(m.reclaimable_packages || '-')} (Rekomendasi: ${escapeHtml(m.cleanup_recommended || '-')})</strong></div>
            `;
            consoleWrap.classList.remove('hidden');
            consoleOutput.textContent = data.output || '';
        } else {
            box.textContent = data.message || 'Gagal menganalisis WinSxS.';
            showToast(data.message || 'Butuh akses Administrator untuk DISM.', 'error');
        }
    } catch (err) {
        box.textContent = `Error: ${err.message}`;
    } finally {
        btn.disabled = false;
    }
}

async function runDismCleanup() {
    const consoleWrap = document.getElementById('dism-console-wrap');
    const consoleOutput = document.getElementById('dism-console-output');
    const restoreHealth = !!document.getElementById('chk-dism-restore').checked;
    const btn = document.getElementById('btn-run-dism');

    consoleWrap.classList.remove('hidden');
    consoleOutput.textContent = 'Menjalankan DISM Component Store Cleanup (mohon tunggu 1 sampai 5 menit)...';
    btn.disabled = true;

    try {
        const res = await fetch('/api/system-tools/dism', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ restore_health: restoreHealth }),
        });
        const data = await res.json();
        if (data.status === 'success') {
            consoleOutput.textContent = `[SUKSES] ${data.message}\n\n${data.output || ''}`;
            showToast('Pembersihan DISM WinSxS selesai. Memindai ulang status sistem...', 'success');
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, state.recycleBin, state.isAdmin);
            await rescanAfterDeletion('dism');
        } else {
            consoleOutput.textContent = `[ERROR] ${data.message}\n\n${data.output || ''}`;
            showToast(data.message, 'error');
        }
    } catch (err) {
        consoleOutput.textContent = `[ERROR] ${err.message}`;
        showToast('Gagal menghubungi server.', 'error');
    } finally {
        btn.disabled = false;
    }
}

async function setHibernation(mode) {
    if (!confirm(`Ubah konfigurasi hibernation ke mode '${mode}'?`)) return;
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
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, state.recycleBin, state.isAdmin);
            await rescanAfterDeletion('hibernation');
        } else {
            showToast(data.message, 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
}

async function launchCleanmgr() {
    showToast(`Membuka Windows Disk Cleanup (${state.activeDrive || 'C:'})...`, 'info');
    try {
        await fetch('/api/system-tools/cleanmgr', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ drive: state.activeDrive || 'C:' }),
        });
    } catch (_) {
        showToast('Gagal membuka Cleanmgr.', 'error');
    }
}

async function fetchShadowCopies(forceMsg = false) {
    const box = document.getElementById('shadow-status-box');
    const cleanBtn = document.getElementById('btn-clean-shadow');
    const cWrap = document.getElementById('shadow-console-wrap');
    const cOut = document.getElementById('shadow-console-output');
    box.textContent = 'Memeriksa Volume Shadow Copy (vssadmin)...';
    cleanBtn.disabled = true;

    try {
        const res = await fetch('/api/system-tools/shadow-copies');
        const data = await res.json();
        if (data.status === 'success') {
            const storages = data.storages || [];
            const lines = storages.map(s =>
                `<div class="hiber-status-row"><span>${escapeHtml(s.volume)}</span><strong>${escapeHtml(s.used)} / Maks ${escapeHtml(s.max)}</strong></div>`
            ).join('');
            box.innerHTML = lines || `<div>Snapshot terdeteksi: ${data.shadows_count || 0}</div>`;
            if (data.output) {
                cWrap.classList.remove('hidden');
                cOut.textContent = data.output;
            }
            cleanBtn.disabled = (data.shadows_count || 0) === 0;
            if (forceMsg) showToast(`Ditemukan ${data.shadows_count || 0} snapshot Shadow Copy.`, 'info');
        } else {
            box.textContent = data.message || 'Butuh akses Administrator.';
            if (forceMsg) showToast(data.message || 'Gagal memeriksa Shadow Copy.', 'error');
        }
    } catch (err) {
        box.textContent = `Error: ${err.message}`;
    }
}

async function cleanOldestShadowCopy() {
    const drv = state.activeDrive || 'C:';
    if (!confirm(`Hapus 1 snapshot Shadow Copy terlama di Drive ${drv}? Restore point yang lebih baru tetap dipertahankan.`)) return;
    const cleanBtn = document.getElementById('btn-clean-shadow');
    const cWrap = document.getElementById('shadow-console-wrap');
    const cOut = document.getElementById('shadow-console-output');
    cleanBtn.disabled = true;

    try {
        const res = await fetch('/api/system-tools/shadow-copies/clean', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ drive: drv }),
        });
        const data = await res.json();
        cWrap.classList.remove('hidden');
        cOut.textContent = (data.message || '') + '\n\n' + (data.output || '');
        if (data.status === 'success') {
            showToast(data.message + ' Memindai ulang...', 'success');
            await rescanAfterDeletion('shadow');
        } else {
            showToast(data.message || 'Gagal menghapus Shadow Copy.', 'error');
        }
    } catch (err) {
        showToast(`Error: ${err.message}`, 'error');
    } finally {
        cleanBtn.disabled = false;
    }
}

async function fetchVhdxStores(forceMsg = false) {
    const box = document.getElementById('vhdx-summary-box');
    const wrap = document.getElementById('vhdx-table-wrap');
    box.textContent = 'Memindai disk virtual WSL2 dan Docker Desktop...';
    wrap.classList.add('hidden');

    try {
        const res = await fetch('/api/system-tools/vhdx');
        const data = await res.json();
        const items = data.items || [];
        if (items.length === 0) {
            box.textContent = 'Tidak ditemukan virtual disk WSL2 (ext4.vhdx) atau Docker Desktop.';
            return;
        }
        box.textContent = `Ditemukan ${items.length} file VHDX dengan total ukuran ${data.total_formatted}.`;
        wrap.classList.remove('hidden');
        wrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th>Tipe &amp; Lokasi</th>
                        <th style="width: 72px;">Disk</th>
                        <th style="width: 110px;">Ukuran</th>
                        <th style="width: 130px; text-align: right;">Aksi</th>
                    </tr>
                </thead>
                <tbody>
                    ${items.map(it => `
                        <tr>
                            <td>
                                <div class="file-meta-name">${escapeHtml(it.kind)}</div>
                                <div class="file-meta-path">${escapeHtml(it.path)}</div>
                            </td>
                            <td class="mono-cell">${escapeHtml(it.drive)}</td>
                            <td class="file-size-cell">${escapeHtml(it.size_formatted)}</td>
                            <td style="text-align: right;">
                                <button type="button" class="btn btn-primary btn-xs" data-path="${encodeURIComponent(it.path)}" onclick="compactVhdxEncoded(this)">
                                    Compact VHDX
                                </button>
                            </td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        `;
        if (forceMsg) showToast(`Ditemukan ${items.length} file VHDX (${data.total_formatted}).`, 'info');
    } catch (err) {
        box.textContent = `Error: ${err.message}`;
    }
}

window.compactVhdxEncoded = async function(btn) {
    const p = decodeURIComponent(btn.getAttribute('data-path'));
    if (!confirm(`Kompresi VHDX akan menjalankan 'wsl --shutdown' terlebih dahulu lalu menjalankan 'diskpart compact' pada:\n${p}\n\nLanjutkan?`)) return;

    const cWrap = document.getElementById('vhdx-console-wrap');
    const cOut = document.getElementById('vhdx-console-output');
    btn.disabled = true;
    cWrap.classList.remove('hidden');
    cOut.textContent = 'Menghentikan WSL2 dan memadatkan blok kosong VHDX (mohon tunggu)...';

    try {
        const res = await fetch('/api/system-tools/vhdx/compact', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: p }),
        });
        const data = await res.json();
        cOut.textContent = (data.message || '') + '\n\n' + (data.output || '');
        if (data.status === 'success') {
            showToast(data.message + ' Memindai ulang...', 'success');
            await rescanAfterDeletion('vhdx');
        } else {
            showToast(data.message || 'Gagal kompresi VHDX.', 'error');
        }
    } catch (err) {
        cOut.textContent = `Error: ${err.message}`;
        showToast(`Error: ${err.message}`, 'error');
    } finally {
        btn.disabled = false;
    }
};

async function elevateToAdmin() {
    showToast('Meminta izin Administrator melalui Windows UAC...', 'info');
    try {
        const res = await fetch('/api/system-tools/elevate', { method: 'POST' });
        const data = await res.json();
        if (data.status === 'success' && data.elevated) {
            showToast('Menghubungkan ke sesi Administrator baru...', 'info');
            for (let i = 0; i < 30; i++) {
                await new Promise(r => setTimeout(r, 400));
                try {
                    const ping = await fetch('/api/ping');
                    if (ping.ok) {
                        const pj = await ping.json();
                        if (pj.is_admin) {
                            showToast('Mode Administrator aktif.', 'success');
                            await fetchDiskStatus(false);
                            return;
                        }
                    }
                } catch (_) {
                    // Server is restarting as admin
                }
            }
            fetchDiskStatus(false);
        } else {
            showToast('Izin Administrator dibatalkan atau gagal. Jalankan run.bat sebagai Administrator.', 'error');
        }
    } catch (err) {
        showToast('Error elevasi: ' + err.message, 'error');
    }
}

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
        document.getElementById('hist-subtab-count').textContent = data.total_entries || 0;

        const entries = data.entries || [];
        if (entries.length === 0) {
            wrap.innerHTML = '<div class="loading-placeholder">Belum ada pembersihan nyata yang tercatat.</div>';
            return;
        }

        wrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th style="width: 155px;">Waktu</th>
                        <th>Aktivitas Pembersihan</th>
                        <th style="width: 70px;">Drive</th>
                        <th style="width: 120px;">Metode</th>
                        <th style="width: 100px;">Item</th>
                        <th style="width: 155px;">Ruang Bebas</th>
                        <th style="width: 110px; text-align: right;">Hasil</th>
                    </tr>
                </thead>
                <tbody>
                    ${entries.map(e => `
                        <tr>
                            <td class="reason-subtext">${escapeHtml(e.date)}</td>
                            <td>
                                <div class="file-meta-name">${escapeHtml(e.detail || e.action)}</div>
                                <div class="reason-subtext"><code>${escapeHtml(e.action)}</code>${e.skipped_count ? ` &bull; Dilewati: ${e.skipped_count}` : ''}</div>
                            </td>
                            <td><span class="drive-pill">${escapeHtml(e.drive || 'C:')}</span></td>
                            <td><span class="source-badge">${e.delete_mode === 'recycle' ? 'Recycle Bin' : 'Permanen'}</span></td>
                            <td>${(e.deleted_count || 0).toLocaleString()}</td>
                            <td>${e.free_before_gb || 0} GB -&gt; <strong>${e.free_after_gb || 0} GB</strong></td>
                            <td class="file-size-cell" style="text-align: right;">+${escapeHtml(e.freed_formatted || '0 B')}</td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        `;
        if (forceMsg) showToast(`Riwayat diperbarui (${entries.length} entri).`, 'info');
    } catch (err) {
        wrap.innerHTML = `<div class="loading-placeholder">Gagal memuat riwayat: ${escapeHtml(err.message)}</div>`;
    }
}

function downloadBlobFile(filename, mimeType, content) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportScanReport(fmt = 'csv') {
    const catEntries = Object.entries(state.categories || {});
    if (catEntries.length === 0) {
        showToast('Belum ada hasil pindai untuk diekspor.', 'info');
        return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    if (fmt === 'json') {
        downloadBlobFile(
            `diskpurge-scan-${stamp}.json`,
            'application/json;charset=utf-8',
            JSON.stringify({ exported_at: new Date().toISOString(), categories: state.categories }, null, 2)
        );
        showToast('Laporan hasil pindai (JSON) berhasil diunduh.', 'success');
        return;
    }
    const escapeCsv = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = ['category_id,category_name,drive,safety,usage_level,is_hidden,requires_admin,size_bytes,size_formatted,modified_date,item_name,path'];
    for (const [catId, cat] of catEntries) {
        for (const item of (cat.items || [])) {
            rows.push([
                catId,
                cat.name,
                item.drive || cat.drive || 'C:',
                item.safety || cat.safety || 'safe',
                item.usage_level || cat.usage_level || 'unused',
                item.is_hidden ? 'true' : 'false',
                item.requires_admin ? 'true' : 'false',
                item.size_bytes || 0,
                item.size_formatted || '0 B',
                item.modified_date || '-',
                item.name || '',
                item.path || '',
            ].map(escapeCsv).join(','));
        }
    }
    downloadBlobFile(`diskpurge-scan-${stamp}.csv`, 'text/csv;charset=utf-8', '\uFEFF' + rows.join('\r\n'));
    showToast('Laporan hasil pindai (CSV) berhasil diunduh.', 'success');
}

function downloadHistoryExport(fmt = 'csv') {
    window.location.href = `/api/history/export?format=${encodeURIComponent(fmt)}`;
}

async function clearCleaningHistory() {
    if (!confirm('Hapus seluruh catatan riwayat pembersihan? File di disk tidak terpengaruh.')) return;
    try {
        const res = await fetch('/api/history/clear', { method: 'POST' });
        const data = await res.json();
        if (data.status === 'success') {
            state.historyLoaded = false;
            showToast('Riwayat pembersihan dikosongkan.', 'info');
            fetchCleaningHistory(false);
        }
    } catch (err) {
        showToast(`Gagal menghapus riwayat: ${err.message}`, 'error');
    }
}

async function fetchWhitelist(forceMsg = false) {
    const wrap = document.getElementById('whitelist-table-wrap');
    if (wrap) wrap.innerHTML = '<div class="loading-placeholder">Memuat daftar pengecualian...</div>';

    try {
        const res = await fetch('/api/whitelist');
        const data = await res.json();
        const entries = data.entries || [];
        state.whitelistEntries = entries;
        state.whitelistLoaded = true;

        const badge = document.getElementById('wl-count-badge');
        const subBadge = document.getElementById('wl-subtab-count');
        if (badge) badge.textContent = `${entries.length} Path`;
        if (subBadge) subBadge.textContent = entries.length;

        if (!wrap) return;
        if (entries.length === 0) {
            wrap.innerHTML = '<div class="loading-placeholder">Belum ada file atau folder yang ditambahkan ke daftar pengecualian.</div>';
            return;
        }

        wrap.innerHTML = `
            <table class="items-table">
                <thead>
                    <tr>
                        <th>Path Dilindungi</th>
                        <th>Catatan</th>
                        <th style="width: 155px;">Ditambahkan</th>
                        <th style="width: 100px; text-align: right;">Aksi</th>
                    </tr>
                </thead>
                <tbody>
                    ${entries.map(e => `
                        <tr>
                            <td class="file-meta-path">${escapeHtml(e.path)}</td>
                            <td class="reason-subtext">${escapeHtml(e.reason || '-')}</td>
                            <td class="reason-subtext">${escapeHtml(e.added_date || '-')}</td>
                            <td style="text-align: right;">
                                <button type="button" class="btn btn-outline-danger btn-xs" data-path="${encodeURIComponent(e.path)}" onclick="removeWhitelistEncoded(this)">
                                    Cabut
                                </button>
                            </td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        `;
        if (forceMsg) showToast(`Daftar pengecualian diperbarui (${entries.length} path).`, 'info');
    } catch (err) {
        if (wrap) wrap.innerHTML = `<div class="loading-placeholder">Gagal memuat whitelist: ${escapeHtml(err.message)}</div>`;
    }
}

async function addManualWhitelist() {
    const pathEl = document.getElementById('wl-path-input');
    const reasonEl = document.getElementById('wl-reason-input');
    const targetPath = (pathEl.value || '').trim();
    const reason = (reasonEl.value || '').trim();
    if (!targetPath) {
        showToast('Masukkan path file atau folder yang akan dilindungi.', 'error');
        pathEl.focus();
        return;
    }
    try {
        const res = await fetch('/api/whitelist', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: targetPath, reason: reason || 'Ditambahkan manual' }),
        });
        const data = await res.json();
        if (data.status === 'success') {
            pathEl.value = '';
            reasonEl.value = '';
            showToast(data.message, 'success');
            await fetchWhitelist(false);
        } else {
            showToast(data.message || 'Gagal menambah pengecualian.', 'error');
        }
    } catch (err) {
        showToast(`Error: ${err.message}`, 'error');
    }
}

window.addToWhitelistEncoded = async function(btn, source = 'junk') {
    const p = decodeURIComponent(btn.getAttribute('data-path'));
    try {
        const res = await fetch('/api/whitelist', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: p, reason: `Dikecualikan dari ${source}` }),
        });
        const data = await res.json();
        if (data.status === 'success') {
            state.selectedPaths.delete(p);
            state.largeSelectedPaths.delete(p);
            updateSelectedCounter();
            updateLargeSelectedCounter();
            showToast(data.message, 'success');
            state.whitelistLoaded = false;
            await fetchWhitelist(false);
            if (source === 'large') await fetchLargeFiles();
            else await runScan({ autoSwitch: false, silentToast: true });
        } else {
            showToast(data.message || 'Gagal menandai whitelist.', 'error');
        }
    } catch (err) {
        showToast(`Error whitelist: ${err.message}`, 'error');
    }
};

window.removeWhitelistEncoded = async function(btn) {
    const p = decodeURIComponent(btn.getAttribute('data-path'));
    try {
        const res = await fetch('/api/whitelist/remove', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: p }),
        });
        const data = await res.json();
        if (data.status === 'success') {
            showToast('Path dicabut dari pengecualian.', 'info');
            await fetchWhitelist(false);
        }
    } catch (err) {
        showToast(`Error: ${err.message}`, 'error');
    }
};

async function clearWhitelistAll() {
    if (!confirm('Kosongkan seluruh daftar pengecualian?')) return;
    try {
        const res = await fetch('/api/whitelist/clear', { method: 'POST' });
        const data = await res.json();
        if (data.status === 'success') {
            showToast('Daftar pengecualian dikosongkan.', 'info');
            await fetchWhitelist(false);
        }
    } catch (err) {
        showToast(`Error: ${err.message}`, 'error');
    }
}

// =========================================================================
// Confirmation Modal & Safe Execution
// =========================================================================

function updateModalConfirmLabel() {
    const dryRun = document.getElementById('modal-dry-run-chk').checked;
    const modeRadio = document.querySelector('input[name="modal-delete-mode"]:checked');
    const mode = modeRadio ? modeRadio.value : 'permanent';
    const btn = document.getElementById('btn-modal-confirm');
    if (dryRun) btn.textContent = 'Jalankan Simulasi (Dry Run)';
    else if (mode === 'recycle') btn.textContent = 'Pindah ke Recycle Bin';
    else btn.textContent = 'Hapus Permanen Sekarang';
}

function openConfirmModal(source = 'junk', singleItem = null) {
    state.pendingCleanTarget = source;
    state.pendingSingleItem = singleItem;
    state.lastFocusedElement = document.activeElement;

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

    const ageWrap = document.getElementById('modal-age-filter-wrap');
    const ageSel = document.getElementById('modal-min-age-select');
    if (ageWrap && ageSel) {
        ageSel.value = '0';
        ageWrap.classList.toggle('hidden', source === 'duplicates' || !!singleItem);
    }

    const defaultMode = (counts.caution > 0 || counts.risky > 0 || source === 'duplicates') ? 'recycle' : 'permanent';
    const targetRadio = document.querySelector(`input[name="modal-delete-mode"][value="${defaultMode}"]`);
    if (targetRadio) targetRadio.checked = true;

    const warnBox = document.getElementById('modal-safety-breakdown');
    if (counts.risky > 0 || counts.caution > 0) {
        warnBox.classList.remove('hidden');
        warnBox.innerHTML =
            '<strong>Perhatian:</strong> Pilihan menyertakan ' +
            (counts.risky > 0 ? `<strong>${counts.risky} item Risiko Tinggi</strong> ` : '') +
            (counts.caution > 0 ? `<strong>${counts.caution} item Perlu Review</strong>` : '') +
            '. Mode Recycle Bin otomatis dipilih agar tetap bisa dipulihkan.';
    } else {
        warnBox.classList.add('hidden');
        warnBox.innerHTML = '';
    }

    updateModalConfirmLabel();
    document.getElementById('confirm-modal').classList.remove('hidden');
    document.getElementById('btn-modal-cancel').focus();
}

function closeConfirmModal() {
    document.getElementById('confirm-modal').classList.add('hidden');
    if (state.lastFocusedElement && typeof state.lastFocusedElement.focus === 'function') {
        state.lastFocusedElement.focus();
    }
}

async function rescanAfterDeletion(scope = 'junk') {
    state.historyLoaded = false;
    state.storageData = null;

    await fetchDiskStatus(false, state.activeDrive);
    const hasJunkScope = state.hasScanned || Object.keys(state.categories || {}).length > 0;

    if (scope === 'large' || scope === 'single_large') {
        state.largeSelectedPaths.clear();
        updateLargeSelectedCounter();
        await fetchLargeFiles();
        if (hasJunkScope) {
            await runScan({ autoSwitch: false, silentToast: true, toastLabel: 'Pemindaian ulang' });
        }
    } else if (scope === 'duplicates') {
        state.duplicateSelectedPaths.clear();
        updateDuplicateSelectedCounter();
        await fetchDuplicates(false);
        if (hasJunkScope) {
            await runScan({ autoSwitch: false, silentToast: true, toastLabel: 'Pemindaian ulang' });
        }
    } else if (scope === 'dep') {
        await fetchProjectDependencies(false);
        if (hasJunkScope) {
            await runScan({ autoSwitch: false, silentToast: true, toastLabel: 'Pemindaian ulang' });
        }
    } else if (scope === 'drivers') {
        await fetchDuplicateDrivers(false);
    } else if (scope === 'shadow') {
        await fetchShadowCopies(false);
    } else if (scope === 'vhdx') {
        await fetchVhdxStores(false);
    } else if (scope === 'dism' || scope === 'hibernation') {
        await fetchSystemToolsStatus();
        if (scope === 'dism') {
            await analyzeWinSxS();
        }
        if (hasJunkScope) {
            await runScan({ autoSwitch: false, silentToast: true, toastLabel: 'Pemindaian ulang' });
        }
    } else if (scope === 'recycle_bin') {
        if (hasJunkScope || state.activeView === 'junk_cleaner') {
            await runScan({ autoSwitch: false, silentToast: false, toastLabel: 'Pemindaian ulang' });
        }
        if (state.largeLoaded) await fetchLargeFiles();
        if (state.duplicatesLoaded) await fetchDuplicates(false);
    } else {
        await runScan({ autoSwitch: false, silentToast: false, toastLabel: 'Pemindaian ulang' });
        if (state.largeLoaded) await fetchLargeFiles();
        if (state.duplicatesLoaded) await fetchDuplicates(false);
    }

    if (state.activeView === 'storage_analyzer') {
        await fetchStorageAnalyzer();
    } else if (state.activeView === 'system_tools' && state.systemSubTab === 'history') {
        await fetchCleaningHistory(false);
    }
}

async function executeClean() {
    const dryRun = document.getElementById('modal-dry-run-chk').checked;
    const modeRadio = document.querySelector('input[name="modal-delete-mode"]:checked');
    const moveToRecycle = modeRadio ? (modeRadio.value === 'recycle') : false;
    const ageEl = document.getElementById('modal-min-age-select');
    const minAgeDays = ageEl ? parseInt(ageEl.value || '0', 10) || 0 : 0;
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

    showToast(dryRun ? 'Menjalankan simulasi...' : (moveToRecycle ? 'Memindahkan ke Recycle Bin...' : 'Menghapus permanen...'), 'info');

    try {
        const res = await fetch('/api/delete-items', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths, dry_run: dryRun, move_to_recycle: moveToRecycle, min_age_days: minAgeDays })
        });
        const data = await res.json();

        if (data.status === 'success') {
            if (dryRun) {
                showToast(`[SIMULASI] ${data.deleted_count.toLocaleString()} item siap diproses (${data.freed_formatted}).`, 'success');
            } else {
                const msg = moveToRecycle
                    ? `Berhasil memindahkan ${data.deleted_count.toLocaleString()} item ke Recycle Bin (${data.freed_formatted}).`
                    : `Berhasil membersihkan ${data.deleted_count.toLocaleString()} item (${data.freed_formatted}).`;
                showToast(`${msg} Memindai ulang...`, 'success');

                if (data.new_disk_info) updateDiskUI(data.new_disk_info, data.new_recycle_bin || state.recycleBin, state.isAdmin);

                if (source === 'junk') {
                    state.selectedPaths.clear();
                    updateSelectedCounter();
                    const banner = document.getElementById('results-banner');
                    document.getElementById('results-title').textContent = moveToRecycle ? 'Dipindahkan ke Recycle Bin' : 'Pembersihan Selesai';
                    document.getElementById('results-desc').textContent =
                        `${data.deleted_count.toLocaleString()} item diproses (${data.freed_formatted}) | Dilewati: ${data.skipped_count.toLocaleString()} file. Memindai ulang...`;
                    banner.classList.remove('hidden');
                }

                await rescanAfterDeletion(source);

                if (source === 'junk') {
                    document.getElementById('results-desc').textContent =
                        `${data.deleted_count.toLocaleString()} item diproses (${data.freed_formatted}) | Dilewati: ${data.skipped_count.toLocaleString()} file. Pemindaian ulang selesai.`;
                } else {
                    showToast('Pemindaian ulang selesai.', 'success');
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
        ? `Bersihkan hanya file berusia > ${minAgeDays} hari dalam kategori ini?`
        : 'Bersihkan seluruh file dalam kategori ini?';
    if (!confirm(msg)) return;

    showToast('Membersihkan kategori...', 'info');
    try {
        const res = await fetch('/api/delete-category', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ category_id: categoryId, dry_run: false, min_age_days: minAgeDays })
        });
        const data = await res.json();
        if (data.status === 'success') {
            const summaryInfo = data.freed_formatted
                ? `${(data.deleted_count || 0).toLocaleString()} item (${data.freed_formatted})`
                : (data.message || 'Kategori dibersihkan');
            showToast(`Berhasil dibersihkan: ${summaryInfo}. Memindai ulang...`, 'success');
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, data.new_recycle_bin || state.recycleBin, state.isAdmin);

            const banner = document.getElementById('results-banner');
            document.getElementById('results-title').textContent = 'Kategori Dibersihkan';
            document.getElementById('results-desc').textContent = `${summaryInfo}. Memindai ulang...`;
            banner.classList.remove('hidden');

            await rescanAfterDeletion('junk');

            document.getElementById('results-desc').textContent = `${summaryInfo}. Pemindaian ulang selesai.`;
        } else {
            showToast('Gagal: ' + data.message, 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
};

window.deleteSingleFileEncoded = async function(btn, source = 'junk') {
    const p = decodeURIComponent(btn.getAttribute('data-path'));
    if (source === 'large') {
        const item = state.largeFiles.find(x => x.path === p);
        if (item) {
            openConfirmModal('single_large', item);
            return;
        }
    }
    if (!confirm(`Hapus item ini?\n${p}`)) return;

    try {
        const res = await fetch('/api/delete-items', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths: [p], dry_run: false })
        });
        const data = await res.json();
        if (data.status === 'success') {
            showToast(`Berhasil dihapus (${data.freed_formatted}). Memindai ulang...`, 'success');
            state.selectedPaths.delete(p);
            state.largeSelectedPaths.delete(p);
            updateSelectedCounter();
            updateLargeSelectedCounter();
            const prefix = source === 'large' ? 'row-large-' : (source === 'dep' ? 'row-dep-' : 'row-');
            const row = document.getElementById(`${prefix}${encodePathId(p)}`);
            if (row) row.remove();
            if (data.new_disk_info) updateDiskUI(data.new_disk_info, data.new_recycle_bin || state.recycleBin, state.isAdmin);
            await rescanAfterDeletion(source);
        } else {
            showToast('Gagal menghapus file.', 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
};

window.openInExplorerEncoded = async function(btn) {
    const p = decodeURIComponent(btn.getAttribute('data-path'));
    try {
        const res = await fetch('/api/open-folder', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: p })
        });
        const data = await res.json();
        if (!data.opened) showToast('File atau folder tidak ditemukan di disk.', 'error');
    } catch (err) {
        showToast('Gagal membuka Explorer: ' + err.message, 'error');
    }
};

async function emptyRecycleBin(targetDrive = state.activeDrive || 'C:') {
    const label = targetDrive === 'ALL' ? 'semua disk' : `Disk ${targetDrive}`;
    if (!confirm(`Kosongkan Recycle Bin untuk ${label}?`)) return;
    showToast(`Mengosongkan Recycle Bin (${label})...`, 'info');
    try {
        const res = await fetch('/api/empty-recycle-bin', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ drive: targetDrive }),
        });
        const data = await res.json();
        if (data.status === 'success') {
            showToast(`Recycle Bin (${label}) berhasil dikosongkan. Memindai ulang...`, 'success');
            if (state.activeView === 'junk_cleaner') {
                const banner = document.getElementById('results-banner');
                document.getElementById('results-title').textContent = 'Recycle Bin Dikosongkan';
                document.getElementById('results-desc').textContent = `Recycle Bin ${label} dikosongkan. Memindai ulang...`;
                banner.classList.remove('hidden');
                await rescanAfterDeletion('recycle_bin');
                document.getElementById('results-desc').textContent = `Recycle Bin ${label} dikosongkan. Pemindaian ulang selesai.`;
            } else {
                await rescanAfterDeletion('recycle_bin');
            }
        } else {
            showToast('Gagal mengosongkan Recycle Bin.', 'error');
        }
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    }
}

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
    const tag = type === 'success' ? '[OK]' : (type === 'error' ? '[ERR]' : '[INFO]');
    toast.innerHTML = `<span class="toast-tag">${tag}</span><span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.25s ease';
        setTimeout(() => toast.remove(), 250);
    }, 4200);
}
