const mongoose = require('mongoose');

const detectionSchema = new mongoose.Schema({
    url: {
        type: String,
        required: true,
        index: true
    },
    domain: {
        type: String,
        required: true,
        index: true
    },
    isPhishing: {
        type: Boolean,
        required: true
    },
    riskScore: {
        type: Number,
        required: true,
        min: 0,
        max: 1
    },
    confidence: {
        type: Number,
        required: true,
        min: 0,
        max: 1
    },
    method: {
        type: String,
        required: true
    },
    reasons: [{
        type: String
    }],
    detailScores: {
        typosquatting: Number,
        domainAnalysis: Number,
        urlStructure: Number,
        contentAnalysis: Number,
        behavioralAnalysis: Number
    },
    features: {
        domain: String,
        urlLength: Number,
        isHttps: Boolean,
        suspiciousKeywords: Number,
        subdomainCount: Number,
        hasIPAddress: Boolean
    },
    userAgent: String,
    ipAddress: String,
    timestamp: {
        type: Date,
        default: Date.now,
        index: true
    },
    userFeedback: {
        isCorrect: Boolean,
        feedback: String,
        feedbackTimestamp: Date
    }
});

// Indexes for better performance
detectionSchema.index({ domain: 1, timestamp: -1 });
detectionSchema.index({ isPhishing: 1, timestamp: -1 });
detectionSchema.index({ riskScore: -1 });

module.exports = mongoose.model('Detection', detectionSchema);
