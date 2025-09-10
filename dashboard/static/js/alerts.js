// Initialize WebSocket connection
const socket = io();

// Current filter settings
let currentFilter = 'all';

// Initialize alerts table
function initializeAlertsTable() {
    fetchAlerts();
    
    // Set up filter buttons
    document.querySelectorAll('.severity-filter').forEach(button => {
        button.addEventListener('click', function() {
            // Remove active class from all buttons
            document.querySelectorAll('.severity-filter').forEach(btn => {
                btn.classList.remove('active');
            });
            
            // Add active class to clicked button
            this.classList.add('active');
            
            // Update filter and fetch alerts
            currentFilter = this.getAttribute('data-severity');
            fetchAlerts();
        });
    });
}

// Fetch alerts based on current filter
function fetchAlerts() {
    const tableBody = document.getElementById('alerts-table-body');
    tableBody.innerHTML = `
        <tr>
            <td colspan="7" class="text-center py-4">
                <div class="spinner-border text-primary" role="status">
                    <span class="visually-hidden">Loading...</span>
                </div>
            </td>
        </tr>
    `;
    
    let url = '/api/alerts/recent?limit=50';
    if (currentFilter !== 'all') {
        url = `/api/alerts/severity/${currentFilter}?limit=50`;
    }
    
    fetch(url)
        .then(response => response.json())
        .then(alerts => {
            if (alerts.length === 0) {
                tableBody.innerHTML = `
                    <tr>
                        <td colspan="7" class="text-center py-4">No alerts found</td>
                    </tr>
                `;
                return;
            }
            
            tableBody.innerHTML = '';
            
            alerts.forEach(alert => {
                const timestamp = new Date(alert.timestamp).toLocaleString();
                const packetData = alert.packet_data || {};
                
                tableBody.innerHTML += `
                    <tr>
                        <td>${timestamp}</td>
                        <td>${alert.signature_name}</td>
                        <td>${packetData.protocol || 'N/A'}</td>
                        <td>${packetData.src_ip ? `${packetData.src_ip}${packetData.src_port ? ':' + packetData.src_port : ''}` : 'N/A'}</td>
                        <td>${packetData.dst_ip ? `${packetData.dst_ip}${packetData.dst_port ? ':' + packetData.dst_port : ''}` : 'N/A'}</td>
                        <td><span class="severity-badge severity-${alert.severity}">${alert.severity}</span></td>
                        <td>
                            <button class="btn btn-sm btn-outline-primary view-details" data-alert-id="${alert.alert_id}">
                                Details
                            </button>
                        </td>
                    </tr>
                `;
            });
            
            // Add event listeners to detail buttons
            document.querySelectorAll('.view-details').forEach(button => {
                button.addEventListener('click', function() {
                    const alertId = this.getAttribute('data-alert-id');
                    showAlertDetails(alertId);
                });
            });
        })
        .catch(error => {
            console.error('Error fetching alerts:', error);
            tableBody.innerHTML = `
                <tr>
                    <td colspan="7" class="text-center py-4 text-danger">
                        Error loading alerts. Please try again.
                    </td>
                </tr>
            `;
        });
}

// Show alert details in modal
function showAlertDetails(alertId) {
    const alertDetailContent = document.getElementById('alert-detail-content');
    const modal = new bootstrap.Modal(document.getElementById('alertDetailModal'));
    
    // Show loading state
    alertDetailContent.innerHTML = `
        <div class="d-flex justify-content-center">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Loading...</span>
            </div>
        </div>
    `;
    
    // Show the modal
    modal.show();
    
    // Fetch alert details
    fetch(`/api/alerts/detail/${alertId}`)
        .then(response => response.json())
        .then(alert => {
            const timestamp = new Date(alert.timestamp).toLocaleString();
            const packetData = alert.packet_data || {};
            
            let detailHtml = `
                <div class="row mb-3">
                    <div class="col-md-6">
                        <h5>${alert.signature_name}</h5>
                        <div><span class="detail-label">Severity:</span> <span class="severity-badge severity-${alert.severity}">${alert.severity}</span></div>
                        <div><span class="detail-label">Time:</span> ${timestamp}</div>
                    </div>
                    <div class="col-md-6">
                        <div><span class="detail-label">Description:</span> ${alert.signature_description || 'N/A'}</div>
                        <div><span class="detail-label">Alert ID:</span> ${alert.alert_id}</div>
                    </div>
                </div>
                
                <h6>Packet Information</h6>
                <div class="row mb-3">
                    <div class="col-md-6">
                        <div><span class="detail-label">Protocol:</span> ${packetData.protocol || 'N/A'}</div>
                        <div><span class="detail-label">Source:</span> ${packetData.src_ip ? `${packetData.src_ip}${packetData.src_port ? ':' + packetData.src_port : ''}` : 'N/A'}</div>
                        <div><span class="detail-label">Destination:</span> ${packetData.dst_ip ? `${packetData.dst_ip}${packetData.dst_port ? ':' + packetData.dst_port : ''}` : 'N/A'}</div>
                    </div>
                    <div class="col-md-6">
                        <div><span class="detail-label">Length:</span> ${packetData.length || 'N/A'} bytes</div>
                        <div><span class="detail-label">Source MAC:</span> ${packetData.src_mac || 'N/A'}</div>
                        <div><span class="detail-label">Destination MAC:</span> ${packetData.dst_mac || 'N/A'}</div>
                    </div>
                </div>
            `;
            
            // Add TCP flags if present
            if (packetData.flags) {
                detailHtml += `
                    <h6>TCP Flags</h6>
                    <div class="row mb-3">
                        <div class="col">
                            <div class="packet-data">
                `;
                
                for (const [flag, value] of Object.entries(packetData.flags)) {
                    detailHtml += `<div>${flag}: ${value ? '✓' : '✗'}</div>`;
                }
                
                detailHtml += `
                            </div>
                        </div>
                    </div>
                `;
            }
            
            // Add payload if present
            if (packetData.payload) {
                detailHtml += `
                    <h6>Payload</h6>
                    <div class="packet-data mb-3">
                        ${packetData.payload}
                    </div>
                `;
            }
            
            alertDetailContent.innerHTML = detailHtml;
        })
        .catch(error => {
            console.error('Error fetching alert details:', error);
            alertDetailContent.innerHTML = `
                <div class="alert alert-danger">
                    Error loading alert details. Please try again.
                </div>
            `;
        });
}

// Handle new alerts from WebSocket
socket.on('new_alert', (alert) => {
    console.log('New alert received:', alert);
    
    // Refresh alerts if the filter matches
    if (currentFilter === 'all' || currentFilter === alert.severity) {
        fetchAlerts();
    }
});

// Initialize when the DOM is loaded
document.addEventListener('DOMContentLoaded', initializeAlertsTable);
