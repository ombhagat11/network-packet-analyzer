document.addEventListener('DOMContentLoaded', () => {
    const analysis = window.analysisData || {};
    const rowsPerPage = 8;
    const tableBody = document.getElementById('packetTableBody');
    const searchInput = document.getElementById('packetSearch');
    const protocolFilter = document.getElementById('protocolFilter');
    const sourceFilter = document.getElementById('sourceFilter');
    const destinationFilter = document.getElementById('destinationFilter');
    const sizeFilter = document.getElementById('sizeFilter');
    const prevPageButton = document.getElementById('prevPage');
    const nextPageButton = document.getElementById('nextPage');
    const pageIndicator = document.getElementById('pageIndicator');
    const detailPanel = document.getElementById('detailPanel');
    const detailBody = document.getElementById('detailBody');
    const closePanel = document.getElementById('closePanel');
    const sidebar = document.getElementById('sidebar');
    const sidebarToggle = document.getElementById('sidebarToggle');
    const uploadFileInput = document.getElementById('file');
    const selectedFileName = document.getElementById('selectedFileName');
    const selectedFileMeta = document.getElementById('selectedFileMeta');
    const progressWrap = document.getElementById('progressWrap');
    const progressFill = document.getElementById('progressFill');
    const progressValue = document.getElementById('progressValue');
    const uploadForm = document.getElementById('uploadForm');
    const dropzone = document.getElementById('dropzone');

    const allRows = Array.from(tableBody ? tableBody.querySelectorAll('tr') : []);
    let currentPage = 1;
    let filteredRows = [...allRows];

    function normalizeProtocol(value) {
        return String(value || '').trim().toLowerCase();
    }

    function applyFilters() {
        if (!tableBody || !allRows.length) {
            return;
        }

        const searchTerm = (searchInput?.value || '').toLowerCase().trim();
        const selectedProtocol = normalizeProtocol(protocolFilter?.value);
        const sourceTerm = (sourceFilter?.value || '').toLowerCase().trim();
        const destinationTerm = (destinationFilter?.value || '').toLowerCase().trim();
        const sizeTerm = (sizeFilter?.value || '').toLowerCase().trim();

        filteredRows = allRows.filter((row) => {
            const source = String(row.dataset.source || '').toLowerCase();
            const destination = String(row.dataset.destination || '').toLowerCase();
            const protocol = normalizeProtocol(row.dataset.protocol);
            const length = String(row.dataset.length || '').toLowerCase();
            const info = String(row.dataset.info || '').toLowerCase();
            const time = String(row.dataset.time || '').toLowerCase();

            const matchesSearch = !searchTerm || [source, destination, protocol, length, info, time].some((value) => value.includes(searchTerm));
            const matchesProtocol = !selectedProtocol || selectedProtocol === 'other'
                ? !['tcp', 'udp', 'icmp', 'dns', 'http', 'https', 'arp'].includes(protocol)
                : protocol === selectedProtocol;
            const matchesSource = !sourceTerm || source.includes(sourceTerm);
            const matchesDestination = !destinationTerm || destination.includes(destinationTerm);
            const matchesSize = !sizeTerm || length.includes(sizeTerm);

            return matchesSearch && matchesProtocol && matchesSource && matchesDestination && matchesSize;
        });

        currentPage = 1;
        renderTable();
    }

    function renderTable() {
        if (!tableBody || !allRows.length) {
            return;
        }

        const pageCount = Math.max(1, Math.ceil(filteredRows.length / rowsPerPage));
        const start = (currentPage - 1) * rowsPerPage;
        const end = start + rowsPerPage;

        allRows.forEach((row) => {
            row.style.display = 'none';
        });

        filteredRows.slice(start, end).forEach((row) => {
            row.style.display = '';
        });

        if (pageIndicator) {
            pageIndicator.textContent = `Page ${currentPage} of ${pageCount}`;
        }

        prevPageButton.disabled = currentPage === 1;
        nextPageButton.disabled = currentPage >= pageCount;
    }

    function initializeCharts() {
        if (!analysis.protocol_distribution || !document.getElementById('protocolDistributionChart')) {
            return;
        }

        const palette = ['#4ea1ff', '#8bd9ff', '#6c8bf1', '#a4d6ff', '#3ccf91', '#ffb454'];

        new Chart(document.getElementById('protocolDistributionChart'), {
            type: 'doughnut',
            data: {
                labels: analysis.protocol_distribution.labels,
                datasets: [{
                    data: analysis.protocol_distribution.counts,
                    backgroundColor: palette,
                    borderColor: 'rgba(6, 13, 26, 0.9)',
                    borderWidth: 2,
                }]
            },
            options: { plugins: { legend: { labels: { color: '#dfe9fb' } } } }
        });

        new Chart(document.getElementById('sourceChart'), {
            type: 'bar',
            data: {
                labels: analysis.top_source_ips.labels,
                datasets: [{
                    label: 'Packet Count',
                    data: analysis.top_source_ips.counts,
                    backgroundColor: '#4ea1ff',
                    borderRadius: 8,
                }]
            },
            options: { plugins: { legend: { labels: { color: '#dfe9fb' } } }, scales: { x: { ticks: { color: '#cfe3ff' } }, y: { ticks: { color: '#cfe3ff' } } } }
        });

        new Chart(document.getElementById('destinationChart'), {
            type: 'bar',
            data: {
                labels: analysis.top_destination_ips.labels,
                datasets: [{
                    label: 'Packet Count',
                    data: analysis.top_destination_ips.counts,
                    backgroundColor: '#8bd9ff',
                    borderRadius: 8,
                }]
            },
            options: { plugins: { legend: { labels: { color: '#dfe9fb' } } }, scales: { x: { ticks: { color: '#cfe3ff' } }, y: { ticks: { color: '#cfe3ff' } } } }
        });

        new Chart(document.getElementById('packetSizeChart'), {
            type: 'line',
            data: {
                labels: analysis.packet_size_distribution.labels,
                datasets: [{
                    label: 'Packet Size Values',
                    data: analysis.packet_size_distribution.counts,
                    borderColor: '#3ccf91',
                    backgroundColor: 'rgba(60, 207, 145, 0.18)',
                    fill: true,
                    tension: 0.35,
                }]
            },
            options: { plugins: { legend: { labels: { color: '#dfe9fb' } } }, scales: { x: { ticks: { color: '#cfe3ff' } }, y: { ticks: { color: '#cfe3ff' } } } }
        });

        const timelineLabels = (analysis.packet_details || []).slice(0, 12).map((row, index) => `Pkt ${index + 1}`);
        const timelineValues = (analysis.packet_details || []).slice(0, 12).map((row) => Number(row.Length || 0));
        new Chart(document.getElementById('timelineChart'), {
            type: 'line',
            data: {
                labels: timelineLabels,
                datasets: [{
                    label: 'Packet Length',
                    data: timelineValues,
                    borderColor: '#ffb454',
                    backgroundColor: 'rgba(255, 180, 84, 0.18)',
                    fill: true,
                    tension: 0.3,
                }]
            },
            options: { plugins: { legend: { labels: { color: '#dfe9fb' } } }, scales: { x: { ticks: { color: '#cfe3ff' } }, y: { ticks: { color: '#cfe3ff' } } } }
        });
    }

    function bindPacketInteractions() {
        if (!tableBody) {
            return;
        }

        tableBody.querySelectorAll('tr').forEach((row) => {
            row.addEventListener('click', () => {
                detailPanel.classList.add('open');
                detailBody.innerHTML = `
                    <div><strong>Time:</strong> ${row.dataset.time || 'N/A'}</div>
                    <div><strong>Source:</strong> ${row.dataset.source || 'N/A'}</div>
                    <div><strong>Destination:</strong> ${row.dataset.destination || 'N/A'}</div>
                    <div><strong>Protocol:</strong> ${row.dataset.protocol || 'N/A'}</div>
                    <div><strong>Length:</strong> ${row.dataset.length || 'N/A'}</div>
                    <div><strong>Info:</strong> ${row.dataset.info || 'N/A'}</div>
                `;
            });
        });
    }

    function handlePagination() {
        if (!prevPageButton || !nextPageButton) {
            return;
        }

        prevPageButton.addEventListener('click', () => {
            if (currentPage > 1) {
                currentPage -= 1;
                renderTable();
            }
        });

        nextPageButton.addEventListener('click', () => {
            const pageCount = Math.max(1, Math.ceil(filteredRows.length / rowsPerPage));
            if (currentPage < pageCount) {
                currentPage += 1;
                renderTable();
            }
        });
    }

    function handleSidebarToggle() {
        if (!sidebar || !sidebarToggle) {
            return;
        }

        sidebarToggle.addEventListener('click', () => {
            sidebar.classList.toggle('open');
        });
    }

    function handlePrint() {
        const printButton = document.getElementById('printDashboard');
        if (printButton) {
            printButton.addEventListener('click', () => window.print());
        }
    }

    function handleUploadPage() {
        if (!uploadFileInput || !selectedFileName || !selectedFileMeta || !uploadForm || !progressWrap) {
            return;
        }

        uploadFileInput.addEventListener('change', () => {
            const file = uploadFileInput.files[0];
            if (!file) {
                selectedFileName.textContent = 'No file selected';
                selectedFileMeta.textContent = 'Choose a CSV export to begin.';
                return;
            }

            selectedFileName.textContent = file.name;
            selectedFileMeta.textContent = `${file.size} bytes • ${file.type || 'CSV file'}`;
        });

        dropzone.addEventListener('dragover', (event) => {
            event.preventDefault();
            dropzone.style.borderColor = 'rgba(139, 217, 255, 0.9)';
        });

        dropzone.addEventListener('dragleave', () => {
            dropzone.style.borderColor = 'rgba(122, 179, 255, 0.5)';
        });

        uploadForm.addEventListener('submit', () => {
            progressWrap.classList.remove('d-none');
            let progress = 0;
            const interval = setInterval(() => {
                progress += 12;
                progressFill.style.width = `${Math.min(progress, 100)}%`;
                progressValue.textContent = `${Math.min(progress, 100)}%`;
                if (progress >= 100) {
                    clearInterval(interval);
                }
            }, 140);
        });
    }

    initializeCharts();
    bindPacketInteractions();
    handlePagination();
    handleSidebarToggle();
    handlePrint();
    handleUploadPage();

    [searchInput, protocolFilter, sourceFilter, destinationFilter, sizeFilter].forEach((control) => {
        control?.addEventListener('input', applyFilters);
        control?.addEventListener('change', applyFilters);
    });

    if (closePanel) {
        closePanel.addEventListener('click', () => detailPanel.classList.remove('open'));
    }

    renderTable();
});
