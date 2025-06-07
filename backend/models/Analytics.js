const mongoose = require('mongoose');

const analyticsSchema = new mongoose.Schema({
    date: {
        type: Date,
        required: true,
        index: true
    },
    totalDetections: {
        type: Number,
        default: 0
    },
    phishingDetected: {
        type: Number,
        default: 0
    },
    safeDetected: {
        type: Number,
        default: 0
    },
    userReports: {
        type: Number,
        default: 0
    },
    topDomains: [{
        domain: String,
        count: Number,
        riskScore: Number
    }],
    topThreats: [{
        url: String,
        threatType: String,
        reportCount: Number
    }]
});

analyticsSchema.index({ date: -1 });

module.exports = mongoose.model('Analytics', analyticsSchema);
