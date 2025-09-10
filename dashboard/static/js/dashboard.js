// Initialize WebSocket connection
const socket = io();

// Chart configuration and data
let trafficChartData = {
    labels: Array.from({length: 20}, (_, i) => i+1),
    datasets: [
        {
            label: 'Packets per second',
            data: Array(20).fill(0),
            borderColor: 'rgba(75, 192, 192, 1)',
            backgroundColor: 'rgba(75, 192, 192, 0.2)',
            tension: 0.4,
            fill: true
        }
    ]
};

let sourceIpData = {
    labels: ['Loading...'],
    datasets: [{
        data: [1],
        backgroundColor: [
            'rgba(255, 99, 132, 0.5)',
            'rgba(54, 162, 235, 0.5)',
            'rgba(255, 206, 86, 0.5)',
            'rgba(75, 192, 192, 0.5)',
            'rgba(153, 102, 255, 0.5)'
        ],
        borderWidth: 1
    }]
};

let protocolData = {
    labels: ['Loading...'],
    datasets: [{
        data: [1],
        backgroundColor: [
            'rgba(255, 99, 132, 0.5)',
            'rgba(54, 162, 235, 0.5)',
            'rgba(255, 206, 86, 0.5)',
            'rgba(75, 192, 192, 0.5)',
            'rgba(153, 102, 255, 0.5)'
        ],
        borderWidth: 1
    }]
};

// Initialize charts
const trafficChart = new Chart(
    document.getElementById('trafficChart'),
    {
        type: 'line',
        data: trafficChartData,
        options: {
            responsive: true,
            plugins: {
                title: {
                    display: true,
                    text: 'Network Traffic Rate'
                },
            },
            scales: {
                y: {
                    beginAtZero: true,
                    title: {
                        display: true,
                        text: 'Packets/sec'
                    }
                }
            }
        }
    }
);

const sourceIpChart = new Chart(
    document.getElementById('sourceIpChart'),
    {
        type: 'pie',
        data: sourceIpData,
        options: {
            responsive: true,
            plugins: {
                legend: {
                    position: 'bottom',
                },
                title: {
                    display: true,
                    text: 'Source IP Distribution'
                }
            }
        }
    }
);

const protocolChart = new Chart(
    document.getElementById('protocolChart'),
    {
        type: 'doughnut',
        data: protocolData,
        options: {
            responsive: true,
            plugins: {
                legend: {
                    position: 'bottom',
                },
                title: {
                    display: true,
                    text: 'Protocol Distribution'
                }
            }
        }
    }
);

// Alert counts
let alertCounts = {
    high: 0,
    medium: 0,
    low: 0
};

// Update charts with randomized data (for demo purposes)
function updateDemoCharts() {
    // Update traffic chart
    trafficChartData.datasets[0].data.shift();
    trafficChartData.datasets[0].data.push(Math.floor(Math.random() * 50));
    trafficChart.update();
    
    // Periodically update the source IP and protocol charts
    if (Math.random() > 0.9) {
        updateSourceIpChart();
        updateProtocolChart();
    }
}

function updateSourceIpChart() {
    sourceIpData.labels = [
        '192.168.1.101', 
        '192.168.1.102', 
        '10.0.0.25', 
        '172.16.0.5', 
        'Other'
    ];
    sourceIpData.datasets[0].data = [
        Math.floor(Math.random() * 100),
        Math.floor(Math.random() * 80),
        Math.floor(Math.random() * 60),
        Math.floor(Math.random() * 40),
        Math.floor(Math.random() * 20)
    ];
    sourceIpChart.update();
}

function updateProtocolChart() {
    protocolData.labels = ['TCP', 'UDP', 'ICMP', 'ARP', 'Other'];
    protocolData.datasets[0].data = [
        Math.floor(Math.random() * 100),
        Math.floor(Math.random() * 70),
        Math.floor(Math.random() * 30),
        Math.floor(Math.random() * 20),
        Math.floor(Math.random() * 10)
    ];
    protocolChart.update();
}

// Fetch and display recent alerts
function fetchRecentAlerts() {
    fetch('/api/alerts/recent?limit=5')
        .then(response => response.json())
        .then(alerts => {
            const alertsContainer = document.getElementById('recent-alerts');
            
            if (alerts.length === 0) {
                alertsContainer.innerHTML = `
                    <div class="list-group-item text-center text-muted">
                        No recent alerts
                    </div>
                `;
                return;
            }
            
            alertsContainer.innerHTML = '';
            
            alerts.forEach(alert => {
                const severityClass = `alert-${alert.severity}`;
                const timestamp = new Date(alert.timestamp).toLocaleTimeString();
                
                alertsContainer.innerHTML += `
                    <div class="list-group-item ${severityClass}">
                        <div class="d-flex justify-content-between align-items-center">
                            <div>
                                <strong>${alert.signature_name}</strong>
                                <div class="small text-muted">${timestamp}</div>
                            </div>
                            <span class="severity-badge severity-${alert.severity}">${alert.severity}</span>
                        </div>
                    </div>
                `;
            });
        })
        .catch(error => console.error('Error fetching recent alerts:', error));
}

// Fetch and update alert counts
function updateAlertCounts() {
    document.getElementById('high-count').textContent = alertCounts.high;
    document.getElementById('medium-count').textContent = alertCounts.medium;
    document.getElementById('low-count').textContent = alertCounts.low;
}

// Socket.io event handlers
socket.on('connect', () => {
    console.log('Connected to WebSocket');
});

socket.on('new_alert', (alert) => {
    console.log('New alert received:', alert);
    
    // Update alert counts
    alertCounts[alert.severity]++;
    updateAlertCounts();
    
    // Refresh recent alerts list
    fetchRecentAlerts();
});

// Initialize with demo data
updateSourceIpChart();
updateProtocolChart();
updateAlertCounts();
fetchRecentAlerts();

// Update traffic chart every second with demo data
setInterval(updateDemoCharts, 1000);
