document.addEventListener('DOMContentLoaded', function() {
    console.log('PhishGuard popup loaded');
    
    const analyzeBtn = document.getElementById('analyzeBtn');
    const reportBtn = document.getElementById('reportBtn');
    const statusDiv = document.getElementById('status');
    const urlDiv = document.getElementById('currentUrl');
    const lastCheckedDiv = document.getElementById('lastChecked');
    
    // Get current tab URL
    chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
        const currentUrl = tabs[0].url;
        console.log('Current URL:', currentUrl);
        
        if (urlDiv) {
            urlDiv.textContent = currentUrl;
        }
    });
    
    // Analyze button click handler
    if (analyzeBtn) {
        analyzeBtn.addEventListener('click', function() {
            console.log('Analyze button clicked');
            analyzeCurrentPage();
        });
    }
    
    // Report button click handler
    if (reportBtn) {
        reportBtn.addEventListener('click', function() {
            console.log('Report button clicked');
            reportPhishing();
        });
    }
    
    async function analyzeCurrentPage() {
        try {
            console.log('Starting analysis...');
            
            // Update UI to show loading
            if (statusDiv) {
                statusDiv.innerHTML = '🔄 Analyzing...';
                statusDiv.className = 'status loading';
            }
            
            // Get current tab
            const tabs = await chrome.tabs.query({active: true, currentWindow: true});
            const currentUrl = tabs[0].url;
            
            console.log('Analyzing URL:', currentUrl);
            
            // Make request to backend
            const response = await fetch('http://localhost:5000/api/detect', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    url: currentUrl,
                    userBehavior: {},
                    pageContent: {}
                })
            });
            
            console.log('Response status:', response.status);
            
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            
            const result = await response.json();
            console.log('Analysis result:', result);
            
            // Update UI with results
            displayResults(result);
            
        } catch (error) {
            console.error('Analysis failed:', error);
            
            if (statusDiv) {
                statusDiv.innerHTML = `❌ Error<br>Analysis failed. Make sure backend is running!<br><small>Error: ${error.message}</small>`;
                statusDiv.className = 'status error';
            }
        }
    }
    
    function displayResults(result) {
        if (!statusDiv) return;
        
        const riskScore = result.riskScore || 0;
        const isPhishing = result.isPhishing || false;
        const message = result.message || 'Analysis complete';
        const reasons = result.detectionReasons || [];
        
        let statusClass = 'safe';
        let statusIcon = '✅';
        
        if (isPhishing) {
            statusClass = 'danger';
            statusIcon = '🚨';
        } else if (riskScore > 0.4) {
            statusClass = 'warning';
            statusIcon = '⚠️';
        }
        
        let reasonsHtml = '';
        if (reasons.length > 0) {
            reasonsHtml = '<br><small>Reasons: ' + reasons.join(', ') + '</small>';
        }
        
        statusDiv.innerHTML = `
            ${statusIcon} ${message}
            <br><small>Risk Score: ${(riskScore * 100).toFixed(1)}%</small>
            ${reasonsHtml}
        `;
        statusDiv.className = `status ${statusClass}`;
        
        // Update last checked time
        if (lastCheckedDiv) {
            lastCheckedDiv.textContent = new Date().toLocaleTimeString();
        }
    }
    
    async function reportPhishing() {
        try {
            console.log('Reporting phishing...');
            
            const tabs = await chrome.tabs.query({active: true, currentWindow: true});
            const currentUrl = tabs[0].url;
            
            const response = await fetch('http://localhost:5000/api/report', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    url: currentUrl,
                    reportType: 'phishing',
                    timestamp: new Date().toISOString()
                })
            });
            
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            
            const result = await response.json();
            console.log('Report result:', result);
            
            // Show success message
            if (statusDiv) {
                statusDiv.innerHTML = '✅ Report submitted successfully!';
                statusDiv.className = 'status success';
            }
            
        } catch (error) {
            console.error('Report failed:', error);
            
            if (statusDiv) {
                statusDiv.innerHTML = `❌ Report failed: ${error.message}`;
                statusDiv.className = 'status error';
            }
        }
    }
});
