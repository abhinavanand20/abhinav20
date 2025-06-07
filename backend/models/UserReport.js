const mongoose = require('mongoose');

const userReportSchema = new mongoose.Schema({
    url: {
        type: String,
        required: true
    },
    reportType: {
        type: String,
        enum: ['phishing', 'safe', 'malware', 'spam'],
        required: true
    },
    description: String,
    userEmail: String,
    userAgent: String,
    ipAddress: String,
    screenshot: String,
    processed: {
        type: Boolean,
        default: false
    },
    processingResult: {
        action: String,
        notes: String,
        processedBy: String,
        processedAt: Date
    },
    timestamp: {
        type: Date,
        default: Date.now
    }
});

module.exports = mongoose.model('UserReport', userReportSchema);
