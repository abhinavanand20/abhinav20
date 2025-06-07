const express = require('express');
const cors = require('cors');
require('dotenv').config();

// Import database connection and models
const connectDB = require('./config/database');
const Detection = require('./models/Detection');
const ThreatIntelligence = require('./models/ThreatIntelligence');
const UserReport = require('./models/UserReport');
const Analytics = require('./models/Analytics');

const app = express();
const PORT = process.env.PORT || 5000;

// Connect to database
connectDB();

// CORS configuration
app.use(cors({
    origin: function (origin, callback) {
        if (!origin) return callback(null, true);
        if (origin.startsWith('http://localhost:') ||
            origin.startsWith('chrome-extension://') ||
            origin === 'https://phishguard-ai.vercel.app') {  
            return callback(null, true);
        }
        return callback(null, false);
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));


app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Enhanced URL Analysis with Database Integration
async function analyzeURLWithDB(url, userAgent = '', ipAddress = '') {
    try {
        const urlObj = new URL(url);
        const domain = urlObj.hostname.toLowerCase();
        
        console.log(`🔍 Analyzing: ${domain}`);
        
        // Check threat intelligence database first
        const knownThreat = await ThreatIntelligence.findOne({ 
            $or: [
                { url: url },
                { domain: domain }
            ],
            isActive: true
        });
        
        if (knownThreat) {
            console.log(`🎯 Found in threat database: ${knownThreat.threatType}`);
            
            // Update last seen
            knownThreat.lastSeen = new Date();
            knownThreat.reportCount += 1;
            await knownThreat.save();
            
            const isPhishing = ['phishing', 'malware'].includes(knownThreat.threatType);
            const riskScore = knownThreat.severity === 'critical' ? 0.9 : 
                           knownThreat.severity === 'high' ? 0.8 :
                           knownThreat.severity === 'medium' ? 0.6 : 0.4;
            
            return {
                isPhishing: isPhishing,
                riskScore: riskScore,
                confidence: knownThreat.confidence,
                method: "🎯 Threat Intelligence Database",
                reasons: [`Known ${knownThreat.threatType} site`, `Reported ${knownThreat.reportCount} times`],
                detailScores: {
                    typosquatting: 0.1,
                    domainAnalysis: 0.9,
                    urlStructure: 0.8,
                    contentAnalysis: 0.9,
                    behavioralAnalysis: 0.8
                },
                features: {
                    domain: domain,
                    urlLength: url.length,
                    isHttps: urlObj.protocol === 'https:',
                    suspiciousKeywords: 1,
                    subdomainCount: domain.split('.').length,
                    hasIPAddress: /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(domain)
                },
                threatInfo: {
                    source: knownThreat.source,
                    firstSeen: knownThreat.firstSeen,
                    reportCount: knownThreat.reportCount
                }
            };
        }
        
        // Check historical detections for this domain
        const recentDetections = await Detection.find({ 
            domain: domain 
        }).sort({ timestamp: -1 }).limit(10);
        
        let historicalRisk = 0;
        if (recentDetections.length > 0) {
            const avgRisk = recentDetections.reduce((sum, det) => sum + det.riskScore, 0) / recentDetections.length;
            const phishingCount = recentDetections.filter(det => det.isPhishing).length;
            historicalRisk = (avgRisk + (phishingCount / recentDetections.length)) / 2;
            console.log(`📊 Historical data: ${recentDetections.length} detections, avg risk: ${avgRisk.toFixed(2)}`);
        }
        
        // Known safe domains (expanded list)
        const safeDomains = [
            'google.com', 'microsoft.com', 'github.com', 'stackoverflow.com',
            'wikipedia.org', 'amazon.com', 'facebook.com', 'twitter.com',
            'linkedin.com', 'youtube.com', 'apple.com', 'netflix.com',
            'reddit.com', 'instagram.com', 'discord.com', 'zoom.us',
            'dropbox.com', 'slack.com', 'adobe.com', 'salesforce.com',
            'oracle.com', 'ibm.com', 'cisco.com', 'vmware.com'
        ];
        
        const isSafeDomain = safeDomains.some(safe => 
            domain === safe || domain.endsWith('.' + safe)
        );
        
        if (isSafeDomain && historicalRisk < 0.3) {
            return {
                isPhishing: false,
                riskScore: Math.max(0.05, historicalRisk * 0.5),
                confidence: 0.95,
                method: "✅ Domain Whitelist + Historical Analysis",
                reasons: ["Known legitimate domain", "Clean historical record"],
                detailScores: {
                    typosquatting: 0.05,
                    domainAnalysis: 0.1,
                    urlStructure: 0.1,
                    contentAnalysis: 0.05,
                    behavioralAnalysis: 0.1
                },
                features: {
                    domain: domain,
                    urlLength: url.length,
                    isHttps: urlObj.protocol === 'https:',
                    suspiciousKeywords: 0,
                    subdomainCount: domain.split('.').length,
                    hasIPAddress: false
                }
            };
        }
        
        // Advanced heuristic analysis
        let riskScore = 0.2 + (historicalRisk * 0.3);
        let reasons = [];
        let detailScores = {
            typosquatting: 0,
            domainAnalysis: 0,
            urlStructure: 0,
            contentAnalysis: 0,
            behavioralAnalysis: 0
        };
        
        // Typosquatting detection
        const suspiciousChars = /[0-9]/.test(domain.replace(/\./g, ''));
        if (suspiciousChars) {
            riskScore += 0.25;
            detailScores.typosquatting = 0.7;
            reasons.push("Numbers in domain name");
        }
        
        // Suspicious keywords
        const suspiciousKeywords = ['verify', 'secure', 'account', 'login', 'bank', 'paypal', 'amazon', 'microsoft', 'google'];
        const hasSuspiciousKeywords = suspiciousKeywords.some(keyword => 
            domain.includes(keyword) && !safeDomains.some(safe => domain.includes(safe))
        );
        
        if (hasSuspiciousKeywords) {
            riskScore += 0.3;
            detailScores.contentAnalysis = 0.8;
            reasons.push("Suspicious keywords detected");
        }
        
        // Protocol check
        if (urlObj.protocol === 'http:') {
            riskScore += 0.15;
            detailScores.urlStructure = 0.6;
            reasons.push("Non-secure HTTP connection");
        }
        
        // Domain length check
        if (domain.length > 30) {
            riskScore += 0.2;
            detailScores.domainAnalysis = 0.7;
            reasons.push("Unusually long domain name");
        }
        
        // IP address check
        const hasIPAddress = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(domain);
        if (hasIPAddress) {
            riskScore += 0.4;
            detailScores.domainAnalysis = 0.9;
            reasons.push("Direct IP address instead of domain");
        }
        
        // Subdomain analysis
        const subdomainCount = domain.split('.').length;
        if (subdomainCount > 4) {
            riskScore += 0.15;
            detailScores.urlStructure = 0.6;
            reasons.push("Multiple suspicious subdomains");
        }
        
        // Cap risk score
        riskScore = Math.min(riskScore, 0.95);
        
        const isPhishing = riskScore > 0.5;
        const confidence = riskScore > 0.7 ? 0.9 : riskScore > 0.4 ? 0.7 : 0.6;
        
        if (reasons.length === 0) {
            reasons.push("No obvious threats detected");
        }
        
        return {
            isPhishing: isPhishing,
            riskScore: riskScore,
            confidence: confidence,
            method: "🤖 Advanced Heuristic Analysis + Database",
            reasons: reasons,
            detailScores: detailScores,
            features: {
                domain: domain,
                urlLength: url.length,
                isHttps: urlObj.protocol === 'https:',
                suspiciousKeywords: hasSuspiciousKeywords ? 1 : 0,
                subdomainCount: subdomainCount,
                hasIPAddress: hasIPAddress
            }
        };
        
    } catch (error) {
        console.error('❌ URL analysis error:', error);
        return {
            isPhishing: false,
            riskScore: 0.5,
            confidence: 0.3,
            method: "⚠️ Error Analysis",
            reasons: ["Could not analyze URL properly"],
            detailScores: {
                typosquatting: 0.5,
                domainAnalysis: 0.5,
                urlStructure: 0.5,
                contentAnalysis: 0.5,
                behavioralAnalysis: 0.5
            },
            features: {
                domain: 'unknown',
                urlLength: url?.length || 0,
                isHttps: false,
                suspiciousKeywords: 0,
                subdomainCount: 0,
                hasIPAddress: false
            }
        };
    }
}

// Root endpoint
app.get('/', (req, res) => {
    res.json({
        message: '🛡️ PhishGuard AI Backend with Database Integration',
        version: '3.0.0-Database',
        status: 'running',
        features: [
            '🤖 AI-Powered Phishing Detection',
            '🗄️ MongoDB Database Integration',
            '📊 Threat Intelligence Database',
            '📈 Historical Analysis',
            '🔄 Real-time Learning',
            '📱 Chrome Extension Support'
        ],
        endpoints: {
            detect: 'POST /api/detect',
            report: 'POST /api/report',
            feedback: 'POST /api/feedback',
            stats: 'GET /api/stats',
            health: 'GET /api/health'
        }
    });
});

// Enhanced detection endpoint with database saving
app.post('/api/detect', async (req, res) => {
    try {
        const { url } = req.body;
        const userAgent = req.headers['user-agent'] || '';
        const ipAddress = req.ip || req.connection.remoteAddress || '';
        
        if (!url) {
            return res.status(400).json({
                error: 'URL is required',
                message: 'Please provide a URL to analyze'
            });
        }
        
        console.log(`🔍 Detection request: ${url}`);
        
        // Analyze URL with database integration
        const analysis = await analyzeURLWithDB(url, userAgent, ipAddress);
        
        // Save detection to database
        try {
            const detection = new Detection({
                url: url,
                domain: analysis.features.domain,
                isPhishing: analysis.isPhishing,
                riskScore: analysis.riskScore,
                confidence: analysis.confidence,
                method: analysis.method,
                reasons: analysis.reasons,
                detailScores: analysis.detailScores,
                features: analysis.features,
                userAgent: userAgent,
                ipAddress: ipAddress
            });
            
            await detection.save();
            console.log(`💾 Detection saved to database: ${detection._id}`);
        } catch (dbError) {
            console.error('❌ Database save error:', dbError.message);
            // Continue with response even if DB save fails
        }
        
        // Prepare response
        const riskPercentage = Math.round(analysis.riskScore * 100);
        const riskLevel = riskPercentage >= 70 ? 'HIGH' : 
                         riskPercentage >= 40 ? 'MEDIUM' : 'LOW';
        
        res.json({
            url: url,
            isPhishing: analysis.isPhishing,
            riskScore: riskPercentage,
            riskLevel: riskLevel,
            confidence: Math.round(analysis.confidence * 100),
            method: analysis.method,
            reasons: analysis.reasons,
            analysis: {
                domain: analysis.features.domain,
                isSecure: analysis.features.isHttps,
                detailScores: {
                    typosquatting: Math.round(analysis.detailScores.typosquatting * 100),
                    domainAnalysis: Math.round(analysis.detailScores.domainAnalysis * 100),
                    urlStructure: Math.round(analysis.detailScores.urlStructure * 100),
                    contentAnalysis: Math.round(analysis.detailScores.contentAnalysis * 100),
                    behavioralAnalysis: Math.round(analysis.detailScores.behavioralAnalysis * 100)
                }
            },
            recommendation: analysis.isPhishing ? 
                "⚠️ This site appears to be suspicious. Avoid entering personal information." :
                "✅ This site appears to be safe, but always exercise caution online.",
            timestamp: new Date().toISOString(),
            threatInfo: analysis.threatInfo || null
        });
        
    } catch (error) {
        console.error('❌ Detection error:', error);
        res.status(500).json({
            error: 'Detection failed',
            message: 'An error occurred while analyzing the URL',
            timestamp: new Date().toISOString()
        });
    }
});

// User report endpoint - Save user reports to database
app.post('/api/report', async (req, res) => {
    try {
        const { url, reportType, description, userEmail } = req.body;
        const userAgent = req.headers['user-agent'] || '';
        const ipAddress = req.ip || req.connection.remoteAddress || '';
        
        if (!url || !reportType) {
            return res.status(400).json({
                error: 'Missing required fields',
                message: 'URL and report type are required'
            });
        }
        
        console.log(`📝 User report: ${reportType} for ${url}`);
        
        // Save user report
        const userReport = new UserReport({
            url: url,
            reportType: reportType,
            description: description || '',
            userEmail: userEmail || '',
            userAgent: userAgent,
            ipAddress: ipAddress
        });
        
        await userReport.save();
        console.log(`💾 User report saved: ${userReport._id}`);
        
        // Update or create threat intelligence entry
        try {
            const domain = new URL(url).hostname.toLowerCase();
            
            let threatEntry = await ThreatIntelligence.findOne({ 
                $or: [{ url: url }, { domain: domain }]
            });
            
            if (threatEntry) {
                // Update existing entry
                threatEntry.reportCount += 1;
                threatEntry.lastSeen = new Date();
                if (reportType === 'phishing' || reportType === 'malware') {
                    threatEntry.threatType = reportType;
                    threatEntry.severity = threatEntry.reportCount > 5 ? 'high' : 'medium';
                }
            } else {
                // Create new threat entry
                threatEntry = new ThreatIntelligence({
                    url: url,
                    domain: domain,
                    threatType: reportType,
                    severity: 'medium',
                    source: 'user_report',
                    confidence: 0.7,
                    reportCount: 1
                });
            }
            
            await threatEntry.save();
            console.log(`🎯 Threat intelligence updated: ${threatEntry._id}`);
            
        } catch (threatError) {
            console.error('❌ Threat intelligence update error:', threatError.message);
        }
        
        res.json({
            message: 'Report submitted successfully',
            reportId: userReport._id,
            status: 'received',
            timestamp: new Date().toISOString(),
            nextSteps: 'Your report will be reviewed and processed within 24 hours'
        });
        
    } catch (error) {
        console.error('❌ Report submission error:', error);
        res.status(500).json({
            error: 'Report submission failed',
            message: 'An error occurred while processing your report'
        });
    }
});

// Feedback endpoint - User feedback on detection accuracy
app.post('/api/feedback', async (req, res) => {
    try {
        const { url, isCorrect, feedback } = req.body;
        
        if (!url || typeof isCorrect !== 'boolean') {
            return res.status(400).json({
                error: 'Missing required fields',
                message: 'URL and isCorrect (boolean) are required'
            });
        }
        
        console.log(`💬 Feedback for ${url}: ${isCorrect ? 'Correct' : 'Incorrect'}`);
        
        // Find the most recent detection for this URL
        const recentDetection = await Detection.findOne({ url: url })
            .sort({ timestamp: -1 });
        
        if (recentDetection) {
            // Update the detection with user feedback
            recentDetection.userFeedback = {
                isCorrect: isCorrect,
                feedback: feedback || '',
                feedbackTimestamp: new Date()
            };
            
            await recentDetection.save();
            console.log(`💾 Feedback saved for detection: ${recentDetection._id}`);
            
            // If feedback indicates our detection was wrong, adjust threat intelligence
            if (!isCorrect) {
                try {
                    const domain = new URL(url).hostname.toLowerCase();
                    let threatEntry = await ThreatIntelligence.findOne({ 
                        $or: [{ url: url }, { domain: domain }]
                    });
                    
                    if (threatEntry) {
                        // Reduce confidence based on negative feedback
                        threatEntry.confidence = Math.max(0.1, threatEntry.confidence - 0.2);
                        await threatEntry.save();
                        console.log(`🔄 Threat intelligence confidence adjusted`);
                    }
                } catch (threatError) {
                    console.error('❌ Threat intelligence adjustment error:', threatError.message);
                }
            }
        }
        
        res.json({
            message: 'Feedback received successfully',
            status: 'processed',
            timestamp: new Date().toISOString(),
            impact: 'Your feedback helps improve our detection accuracy'
        });
        
    } catch (error) {
        console.error('❌ Feedback processing error:', error);
        res.status(500).json({
            error: 'Feedback processing failed',
            message: 'An error occurred while processing your feedback'
        });
    }
});

// Statistics endpoint - Get detection statistics
app.get('/api/stats', async (req, res) => {
    try {
        console.log('📊 Generating statistics...');
        
        // Get date range (last 30 days)
        const thirtyDaysAgo = new Date();
        thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);
        
        // Aggregate statistics
        const [
            totalDetections,
            phishingDetections,
            safeDetections,
            totalReports,
            topDomains,
            recentThreats
        ] = await Promise.all([
            Detection.countDocuments({ timestamp: { $gte: thirtyDaysAgo } }),
            Detection.countDocuments({ 
                timestamp: { $gte: thirtyDaysAgo }, 
                isPhishing: true 
            }),
            Detection.countDocuments({ 
                timestamp: { $gte: thirtyDaysAgo }, 
                isPhishing: false 
            }),
            UserReport.countDocuments({ timestamp: { $gte: thirtyDaysAgo } }),
            Detection.aggregate([
                { $match: { timestamp: { $gte: thirtyDaysAgo } } },
                { $group: { 
                    _id: '$domain', 
                    count: { $sum: 1 },
                    avgRiskScore: { $avg: '$riskScore' }
                }},
                { $sort: { count: -1 } },
                { $limit: 10 }
            ]),
            ThreatIntelligence.find({ 
                lastSeen: { $gte: thirtyDaysAgo },
                threatType: { $in: ['phishing', 'malware'] }
            })
            .sort({ lastSeen: -1 })
            .limit(5)
            .select('url domain threatType severity reportCount lastSeen')
        ]);
        
        // Calculate detection rate
        const detectionRate = totalDetections > 0 ? 
            Math.round((phishingDetections / totalDetections) * 100) : 0;
        
        // Get daily statistics for the last 7 days
        const sevenDaysAgo = new Date();
        sevenDaysAgo.setDate(sevenDaysAgo.getDate() - 7);
        
        const dailyStats = await Detection.aggregate([
            { $match: { timestamp: { $gte: sevenDaysAgo } } },
            { $group: {
                _id: { 
                    $dateToString: { 
                        format: "%Y-%m-%d", 
                        date: "$timestamp" 
                    }
                },
                total: { $sum: 1 },
                phishing: { 
                    $sum: { $cond: [{ $eq: ["$isPhishing", true] }, 1, 0] }
                },
                safe: { 
                    $sum: { $cond: [{ $eq: ["$isPhishing", false] }, 1, 0] }
                }
            }},
            { $sort: { _id: 1 } }
        ]);
        
        res.json({
            period: 'Last 30 days',
            summary: {
                totalDetections: totalDetections,
                phishingDetected: phishingDetections,
                safeDetected: safeDetections,
                userReports: totalReports,
                detectionRate: `${detectionRate}%`
            },
            trends: {
                dailyStats: dailyStats,
                topDomains: topDomains.map(domain => ({
                    domain: domain._id,
                    detections: domain.count,
                    avgRiskScore: Math.round(domain.avgRiskScore * 100)
                }))
            },
            threats: {
                recent: recentThreats.map(threat => ({
                    url: threat.url,
                    domain: threat.domain,
                    type: threat.threatType,
                    severity: threat.severity,
                    reports: threat.reportCount,
                    lastSeen: threat.lastSeen
                }))
            },
            timestamp: new Date().toISOString()
        });
        
    } catch (error) {
        console.error('❌ Statistics generation error:', error);
        res.status(500).json({
            error: 'Statistics generation failed',
            message: 'An error occurred while generating statistics'
        });
    }
});

// Health check endpoint
app.get('/api/health', async (req, res) => {
    try {
        // Check database connection
        const dbStatus = await Detection.countDocuments().limit(1);
        
        res.json({
            status: 'healthy',
            timestamp: new Date().toISOString(),
            version: '3.0.0-Database',
            database: {
                status: 'connected',
                collections: ['Detection', 'ThreatIntelligence', 'UserReport', 'Analytics']
            },
            uptime: process.uptime(),
            memory: {
                used: Math.round(process.memoryUsage().heapUsed / 1024 / 1024) + ' MB',
                total: Math.round(process.memoryUsage().heapTotal / 1024 / 1024) + ' MB'
            }
        });
    } catch (error) {
        res.status(500).json({
            status: 'unhealthy',
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// Bulk detection endpoint for Chrome extension
app.post('/api/detect/bulk', async (req, res) => {
    try {
        const { urls } = req.body;
        
        if (!urls || !Array.isArray(urls) || urls.length === 0) {
            return res.status(400).json({
                error: 'Invalid input',
                message: 'Please provide an array of URLs'
            });
        }
        
        if (urls.length > 10) {
            return res.status(400).json({
                error: 'Too many URLs',
                message: 'Maximum 10 URLs allowed per request'
            });
        }
        
        console.log(`🔍 Bulk detection request: ${urls.length} URLs`);
        
        const results = [];
        
        for (const url of urls) {
            try {
                const analysis = await analyzeURLWithDB(url);
                const riskPercentage = Math.round(analysis.riskScore * 100);
                
                results.push({
                    url: url,
                    isPhishing: analysis.isPhishing,
                    riskScore: riskPercentage,
                    riskLevel: riskPercentage >= 70 ? 'HIGH' : 
                              riskPercentage >= 40 ? 'MEDIUM' : 'LOW',
                    domain: analysis.features.domain
                });
                
                // Save to database (async, don't wait)
                const detection = new Detection({
                    url: url,
                    domain: analysis.features.domain,
                    isPhishing: analysis.isPhishing,
                    riskScore: analysis.riskScore,
                    confidence: analysis.confidence,
                    method: analysis.method,
                    reasons: analysis.reasons,
                    detailScores: analysis.detailScores,
                    features: analysis.features,
                    userAgent: req.headers['user-agent'] || '',
                    ipAddress: req.ip || ''
                });
                
                detection.save().catch(err => 
                    console.error('❌ Bulk detection save error:', err.message)
                );
                
            } catch (urlError) {
                results.push({
                    url: url,
                    error: 'Analysis failed',
                    isPhishing: false,
                    riskScore: 0,
                    riskLevel: 'UNKNOWN'
                });
            }
        }
        
        res.json({
            results: results,
            processed: results.length,
            timestamp: new Date().toISOString()
        });
        
    } catch (error) {
        console.error('❌ Bulk detection error:', error);
        res.status(500).json({
            error: 'Bulk detection failed',
            message: 'An error occurred during bulk analysis'
        });
    }
});

// Error handling middleware
app.use((err, req, res, next) => {
    console.error('❌ Unhandled error:', err);
    res.status(500).json({
        error: 'Internal server error',
        message: 'An unexpected error occurred',
        timestamp: new Date().toISOString()
    });
});

// 404 handler - Fixed
app.use((req, res) => {
    res.status(404).json({
        error: 'Endpoint not found',
        message: `The endpoint ${req.method} ${req.originalUrl} does not exist`,
        availableEndpoints: [
            'GET /',
            'POST /api/detect',
            'POST /api/detect/bulk',
            'POST /api/report',
            'POST /api/feedback',
            'GET /api/stats',
            'GET /api/health'
        ]
    });
});


// Start server
app.listen(PORT, () => {
    console.log('🚀 PhishGuard AI Backend Started!');
    console.log(`📡 Server running on port ${PORT}`);
    console.log(`🌐 API URL: http://localhost:${PORT}`);
    console.log(`🗄️  Database: MongoDB Atlas Connected`);
    console.log('📊 Available endpoints:');
    console.log('   GET  / - API Information');
    console.log('   POST /api/detect - Single URL Detection');
    console.log('   POST /api/detect/bulk - Bulk URL Detection');
    console.log('   POST /api/report - Submit User Report');
    console.log('   POST /api/feedback - Submit Feedback');
    console.log('   GET  /api/stats - Detection Statistics');
    console.log('   GET  /api/health - Health Check');
    console.log('🛡️  PhishGuard AI is ready to protect users!');
});

// Graceful shutdown
process.on('SIGINT', async () => {
    console.log('\n🛑 Shutting down PhishGuard AI Backend...');
    try {
        await require('mongoose').connection.close();
        console.log('🗄️  Database connection closed');
        console.log('👋 PhishGuard AI Backend stopped gracefully');
        process.exit(0);
    } catch (error) {
        console.error('❌ Error during shutdown:', error);
        process.exit(1);
    }
});

process.on('SIGTERM', async () => {
    console.log('\n🛑 Received SIGTERM, shutting down gracefully...');
    try {
        await require('mongoose').connection.close();
        console.log('🗄️  Database connection closed');
        process.exit(0);
    } catch (error) {
        console.error('❌ Error during shutdown:', error);
        process.exit(1);
    }
});
