const mongoose = require('mongoose');

const threatSchema = new mongoose.Schema({
    url: {
        type: String,
        required: true,
        unique: true,
        index: true
    },
    domain: {
        type: String,
        required: true,
        index: true
    },
    threatType: {
        type: String,
        enum: ['phishing', 'malware', 'spam', 'suspicious', 'safe'],
        required: true
    },
    severity: {
        type: String,
        enum: ['low', 'medium', 'high', 'critical'],
        default: 'medium'
    },
    source: {
        type: String,
        enum: ['user_report', 'ai_detection', 'external_api', 'manual_review'],
        required: true
    },
    confidence: {
        type: Number,
        min: 0,
        max: 1,
        default: 0.5
    },
    reportCount: {
        type: Number,
        default: 1
    },
    lastSeen: {
        type: Date,
        default: Date.now
    },
    firstSeen: {
        type: Date,
        default: Date.now
    },
    isActive: {
        type: Boolean,
        default: true
    },
    metadata: {
        title: String,
        description: String,
        screenshot: String,
        ipAddress: String,
        registrar: String,
        creationDate: Date
    }
});

threatSchema.index({ domain: 1, threatType: 1 });
threatSchema.index({ lastSeen: -1 });

module.exports = mongoose.model('ThreatIntelligence', threatSchema);
