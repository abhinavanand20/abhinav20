// PhishGuard AI Background Script
class PhishGuardBackground {
    constructor() {
        this.init();
    }
    
    init() {
        console.log('🛡️ PhishGuard AI Background Service Started');
        
        // Listen for tab updates (when user navigates to new page)
        chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
            if (changeInfo.status === 'complete' && tab.url) {
                this.checkUrlInBackground(tab.url, tabId);
            }
        });
        
        // Listen for extension installation
        chrome.runtime.onInstalled.addListener((details) => {
            if (details.reason === 'install') {
                this.showWelcomeMessage();
            }
        });
    }
    
    async checkUrlInBackground(url, tabId) {
        try {
            // Skip internal browser pages
            if (url.startsWith('chrome://') || url.startsWith('chrome-extension://')) {
                return;
            }
            
            // Quick background check for known phishing patterns
            const quickCheck = this.quickPhishingCheck(url);
            
            if (quickCheck.isHighRisk) {
                // Show warning badge
                chrome.action.setBadgeText({
                    text: '⚠️',
                    tabId: tabId
                });
                chrome.action.setBadgeBackgroundColor({
                    color: '#ff4444',
                    tabId: tabId
                });
                
                // Optionally show notification
                this.showPhishingNotification(url, quickCheck.reason);
            } else {
                // Clear badge
                chrome.action.setBadgeText({
                    text: '',
                    tabId: tabId
                });
            }
            
        } catch (error) {
            console.error('Background check failed:', error);
        }
    }
    
    quickPhishingCheck(url) {
        const suspiciousPatterns = [
            // Suspicious domains
            /payp[a4]l/i,
            /g[o0][o0]gle/i,
            /[a4]m[a4]z[o0]n/i,
            /f[a4]ceb[o0][o0]k/i,
            /micr[o0]s[o0]ft/i,
            
            // Suspicious TLDs
            /\.(tk|ml|ga|cf)$/i,
            
            // URL shorteners (can be suspicious)
            /bit\.ly|tinyurl|t\.co/i,
            
            // Suspicious patterns
            /secure.*update/i,
            /verify.*account/i,
            /suspended.*account/i
        ];
        
        for (let pattern of suspiciousPatterns) {
            if (pattern.test(url)) {
                return {
                    isHighRisk: true,
                    reason: `Suspicious pattern detected: ${pattern.source}`
                };
            }
        }
        
        return { isHighRisk: false };
    }
    
    showPhishingNotification(url, reason) {
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icon48.png',
            title: '🛡️ PhishGuard AI Warning',
            message: `Potential phishing site detected: ${new URL(url).hostname}`,
            priority: 2
        });
    }
    
    showWelcomeMessage() {
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icon48.png',
            title: '🛡️ PhishGuard AI Installed',
            message: 'You are now protected from phishing attacks!',
            priority: 1
        });
    }
}

// Initialize background service
new PhishGuardBackground();
