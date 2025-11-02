//npm start(To run)

const mongoose = require('mongoose');

const connectDB = async () => {
    try {
        // Removed deprecated options
        const conn = await mongoose.connect(process.env.MONGODB_URI);

        console.log(`🗄️  MongoDB Connected: ${conn.connection.host}`);
        console.log(`📊 Database: ${conn.connection.name}`);
        
        // Create indexes
        await createIndexes();
        
    } catch (error) {
        console.error('❌ Database connection error:', error.message);
        process.exit(1);
    }
};

const createIndexes = async () => {
    try {
        const Detection = require('../models/Detection');
        const ThreatIntelligence = require('../models/ThreatIntelligence');
        
        await Detection.createIndexes();
        await ThreatIntelligence.createIndexes();
        
        console.log('📊 Database indexes created successfully');
    } catch (error) {
        console.error('❌ Error creating indexes:', error);
    }
};

module.exports = connectDB;
