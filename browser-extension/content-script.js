// PhishGuard AI Content Script - Runs on every webpage
class PhishGuardDetector {
    constructor() {
        this.behaviorData = {
            typingPatterns: [],
            mouseMovements: [],
            formInteractions: [],
            pageLoadTime: Date.now(),
            suspiciousActivity: []
        };
        this.isTracking = false;
        this.init();
    }
    
    init() {
        console.log('🛡️ PhishGuard AI activated on:', window.location.href);
        this.startBehaviorTracking();
        this.analyzePageStructure();
        this.setupMessageListener();
    }
    
    startBehaviorTracking() {
        if (this.isTracking) return;
        this.isTracking = true;
        
        // Track typing patterns (detect hesitation on password fields)
        document.addEventListener('keydown', (event) => {
            this.recordTypingPattern(event);
        });
        
        // Track mouse movements (detect unusual patterns)
        let mouseTimer;
        document.addEventListener('mousemove', (event) => {
            clearTimeout(mouseTimer);
            mouseTimer = setTimeout(() => {
                this.recordMouseMovement(event);
            }, 100); // Throttle to avoid too much data
        });
        
        // Track form interactions
        document.addEventListener('focus', (event) => {
            if (this.isFormField(event.target)) {
                this.recordFormInteraction(event.target, 'focus');
            }
        }, true);
        
        // Detect copy-paste in password fields (suspicious)
        document.addEventListener('paste', (event) => {
            if (event.target.type === 'password') {
                this.behaviorData.suspiciousActivity.push({
                    type: 'password_paste',
                    timestamp: Date.now(),
                    field: this.getFieldInfo(event.target)
                });
            }
        });
    }
    
    recordTypingPattern(event) {
        const currentTime = Date.now();
        const lastPattern = this.behaviorData.typingPatterns[this.behaviorData.typingPatterns.length - 1];
        const timeDelta = lastPattern ? currentTime - lastPattern.timestamp : 0;
        
        this.behaviorData.typingPatterns.push({
            timestamp: currentTime,
            timeDelta: timeDelta,
            fieldType: this.getFieldType(event.target),
            isPasswordField: event.target.type === 'password',
            isEmailField: event.target.type === 'email'
        });
        
        // Detect unusual hesitation (might indicate user is suspicious)
        if (timeDelta > 3000 && this.isSensitiveField(event.target)) {
            this.behaviorData.suspiciousActivity.push({
                type: 'typing_hesitation',
                timestamp: currentTime,
                hesitationTime: timeDelta,
                field: this.getFieldInfo(event.target)
            });
        }
    }
    
    recordMouseMovement(event) {
        // Only record if we don't have too many points
        if (this.behaviorData.mouseMovements.length < 50) {
            this.behaviorData.mouseMovements.push({
                x: event.clientX,
                y: event.clientY,
                timestamp: Date.now()
            });
        }
    }
    
    recordFormInteraction(element, action) {
        this.behaviorData.formInteractions.push({
            action: action,
            fieldType: this.getFieldType(element),
            fieldInfo: this.getFieldInfo(element),
            timestamp: Date.now()
        });
    }
    
    analyzePageStructure() {
        const pageAnalysis = {
            hasLoginForm: this.hasLoginForm(),
            hasPasswordField: document.querySelector('input[type="password"]') !== null,
            hasEmailField: document.querySelector('input[type="email"]') !== null,
            formCount: document.querySelectorAll('form').length,
            linkCount: document.querySelectorAll('a').length,
            suspiciousElements: this.findSuspiciousElements()
        };
        
        this.behaviorData.pageAnalysis = pageAnalysis;
    }
    
    hasLoginForm() {
        const forms = document.querySelectorAll('form');
        for (let form of forms) {
            const hasPassword = form.querySelector('input[type="password"]');
            const hasEmail = form.querySelector('input[type="email"], input[type="text"]');
            if (hasPassword && hasEmail) {
                return true;
            }
        }
        return false;
    }
    
    findSuspiciousElements() {
        const suspicious = [];
        
        // Look for urgent language
        const urgentWords = ['urgent', 'immediate', 'suspend', 'verify now', 'click here', 'limited time'];
        const textContent = document.body.textContent.toLowerCase();
        
        urgentWords.forEach(word => {
            if (textContent.includes(word)) {
                suspicious.push(`Urgent language detected: "${word}"`);
            }
        });
        
        // Look for suspicious links
        const links = document.querySelectorAll('a[href]');
        links.forEach(link => {
            const href = link.href.toLowerCase();
            const text = link.textContent.toLowerCase();
            
            // Check for URL mismatch
            if (text.includes('paypal') && !href.includes('paypal.com')) {
                suspicious.push('Suspicious PayPal link detected');
            }
            if (text.includes('amazon') && !href.includes('amazon.com')) {
                suspicious.push('Suspicious Amazon link detected');
            }
            if (text.includes('google') && !href.includes('google.com')) {
                suspicious.push('Suspicious Google link detected');
            }
        });
        
        return suspicious;
    }
    
    setupMessageListener() {
        chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
            if (request.action === 'getPageData') {
                // Return all collected data to popup
                sendResponse({
                    behaviorData: this.behaviorData,
                    pageContent: {
                        title: document.title,
                        url: window.location.href,
                        domain: window.location.hostname,
                        hasLoginForm: this.behaviorData.pageAnalysis?.hasLoginForm || false,
                        suspiciousElements: this.behaviorData.pageAnalysis?.suspiciousElements || []
                    }
                });
            }
            return true; // Keep message channel open
        });
    }
    
    // Helper methods
    getFieldType(element) {
        if (!element) return 'unknown';
        return element.type || element.tagName.toLowerCase();
    }
    
    getFieldInfo(element) {
        if (!element) return {};
        return {
            type: element.type,
            name: element.name,
            id: element.id,
            placeholder: element.placeholder,
            className: element.className
        };
    }
    
    isSensitiveField(element) {
        if (!element) return false;
        const sensitiveTypes = ['password', 'email'];
        return sensitiveTypes.includes(element.type) || 
               element.name?.toLowerCase().includes('password') ||
               element.name?.toLowerCase().includes('email');
    }
    
    isFormField(element) {
        const formElements = ['INPUT', 'TEXTAREA', 'SELECT'];
        return formElements.includes(element.tagName);
    }
}

// Initialize the detector when page loads
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        new PhishGuardDetector();
    });
} else {
    new PhishGuardDetector();
}
