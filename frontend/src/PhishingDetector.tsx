import React, { useState, useEffect } from 'react';
import axios from 'axios';

interface DetectionResult {
  url: string;
  isPhishing: boolean;
  riskScore: number;
  riskLevel: string;
  confidence: number;
  method: string;
  reasons: string[];
  analysis: {
    domain: string;
    isSecure: boolean;
    detailScores: {
      typosquatting: number;
      domainAnalysis: number;
      urlStructure: number;
      contentAnalysis: number;
      behavioralAnalysis: number;
    };
  };
  recommendation: string;
  timestamp: string;
  threatInfo?: any;
}

interface Stats {
  summary: {
    totalDetections: number;
    phishingDetected: number;
    safeDetected: number;
    userReports: number;
    detectionRate: string;
  };
}

const PhishingDetector: React.FC = () => {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState<DetectionResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [stats, setStats] = useState<Stats | null>(null);
  const [bulkUrls, setBulkUrls] = useState('');
  const [bulkResults, setBulkResults] = useState<any[]>([]);
  const [activeTab, setActiveTab] = useState('single');

  // Load stats on component mount
  useEffect(() => {
    loadStats();
  }, []);

  const loadStats = async () => {
    try {
      const response = await axios.get('http://localhost:5000/api/stats');
      setStats(response.data);
    } catch (error) {
      console.error('Error loading stats:', error);
    }
  };

  const analyzeUrl = async () => {
    if (!url) {
      alert('Please enter a URL');
      return;
    }

    setLoading(true);
    try {
      const response = await axios.post('http://localhost:5000/api/detect', {
        url: url
      });
      setResult(response.data);
      // Refresh stats after detection
      setTimeout(loadStats, 1000);
    } catch (error) {
      console.error('Error analyzing URL:', error);
      alert('Error analyzing URL. Make sure backend is running!');
    } finally {
      setLoading(false);
    }
  };

  const analyzeBulkUrls = async () => {
    const urls = bulkUrls.split('\n').filter(u => u.trim());
    if (urls.length === 0) {
      alert('Please enter URLs (one per line)');
      return;
    }

    if (urls.length > 10) {
      alert('Maximum 10 URLs allowed');
      return;
    }

    setLoading(true);
    try {
      const response = await axios.post('http://localhost:5000/api/detect/bulk', {
        urls: urls
      });
      setBulkResults(response.data.results);
      setTimeout(loadStats, 1000);
    } catch (error) {
      console.error('Error analyzing URLs:', error);
      alert('Error analyzing URLs. Make sure backend is running!');
    } finally {
      setLoading(false);
    }
  };

  const getRiskColor = (riskScore: number) => {
    if (riskScore >= 70) return '#dc3545'; // Red
    if (riskScore >= 40) return '#ffc107'; // Yellow
    return '#28a745'; // Green
  };

  const RiskMeter = ({ score, label }: { score: number; label: string }) => (
    <div style={{ margin: '10px 0' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '5px' }}>
        <span style={{ fontSize: '14px', fontWeight: 'bold' }}>{label}</span>
        <span style={{ fontSize: '14px' }}>{score}%</span>
      </div>
      <div style={{ 
        width: '100%', 
        height: '8px', 
        backgroundColor: '#e9ecef', 
        borderRadius: '4px',
        overflow: 'hidden'
      }}>
        <div style={{
          width: `${score}%`,
          height: '100%',
          backgroundColor: getRiskColor(score),
          transition: 'width 0.3s ease'
        }} />
      </div>
    </div>
  );

  return (
    <div style={{ 
      padding: '20px', 
      maxWidth: '1200px', 
      margin: '0 auto',
      fontFamily: 'Arial, sans-serif'
    }}>
      {/* Header */}
      <div style={{ textAlign: 'center', marginBottom: '30px' }}>
        <h1 style={{ 
          color: '#2c3e50', 
          fontSize: '2.5em',
          marginBottom: '10px'
        }}>
          🛡️ PhishGuard AI
        </h1>
        <p style={{ 
          color: '#6c757d', 
          fontSize: '1.2em',
          marginBottom: '20px'
        }}>
          Advanced AI-Powered Phishing Detection with Database Intelligence
        </p>
        
        {/* Stats Bar */}
        {stats && (
          <div style={{
            display: 'flex',
            justifyContent: 'center',
            gap: '20px',
            flexWrap: 'wrap',
            marginBottom: '20px'
          }}>
            <div style={{ 
              padding: '10px 15px', 
              backgroundColor: '#e3f2fd', 
              borderRadius: '8px',
              minWidth: '120px'
            }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#1976d2' }}>
                {stats.summary.totalDetections}
              </div>
              <div style={{ fontSize: '12px', color: '#666' }}>Total Scans</div>
            </div>
            <div style={{ 
              padding: '10px 15px', 
              backgroundColor: '#ffebee', 
              borderRadius: '8px',
              minWidth: '120px'
            }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#d32f2f' }}>
                {stats.summary.phishingDetected}
              </div>
              <div style={{ fontSize: '12px', color: '#666' }}>Threats Found</div>
            </div>
            <div style={{ 
              padding: '10px 15px', 
              backgroundColor: '#e8f5e9', 
              borderRadius: '8px',
              minWidth: '120px'
            }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#388e3c' }}>
                {stats.summary.safeDetected}
              </div>
              <div style={{ fontSize: '12px', color: '#666' }}>Safe Sites</div>
            </div>
            <div style={{ 
              padding: '10px 15px', 
              backgroundColor: '#fff3e0', 
              borderRadius: '8px',
              minWidth: '120px'
            }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#f57c00' }}>
                {stats.summary.detectionRate}
              </div>
              <div style={{ fontSize: '12px', color: '#666' }}>Detection Rate</div>
            </div>
          </div>
        )}
      </div>

      {/* Tab Navigation */}
      <div style={{ 
        display: 'flex', 
        justifyContent: 'center', 
        marginBottom: '30px',
        borderBottom: '1px solid #dee2e6'
      }}>
        <button
          onClick={() => setActiveTab('single')}
          style={{
            padding: '10px 20px',
            border: 'none',
            backgroundColor: activeTab === 'single' ? '#007bff' : 'transparent',
            color: activeTab === 'single' ? 'white' : '#007bff',
            borderBottom: activeTab === 'single' ? '3px solid #007bff' : '3px solid transparent',
            cursor: 'pointer',
            fontSize: '16px',
            fontWeight: 'bold'
          }}
        >
          🔍 Single URL
        </button>
        <button
          onClick={() => setActiveTab('bulk')}
          style={{
            padding: '10px 20px',
            border: 'none',
            backgroundColor: activeTab === 'bulk' ? '#007bff' : 'transparent',
            color: activeTab === 'bulk' ? 'white' : '#007bff',
            borderBottom: activeTab === 'bulk' ? '3px solid #007bff' : '3px solid transparent',
            cursor: 'pointer',
            fontSize: '16px',
            fontWeight: 'bold'
          }}
        >
          📊 Bulk Analysis
        </button>
      </div>

      {/* Single URL Tab */}
      {activeTab === 'single' && (
        <div>
          <div style={{ 
            marginBottom: '30px',
            padding: '20px',
            backgroundColor: '#f8f9fa',
            borderRadius: '8px'
          }}>
            <h3 style={{ marginBottom: '15px', color: '#495057' }}>
              🔍 Analyze Single URL
            </h3>
            <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
              <input
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                style={{
                  flex: '1',
                  minWidth: '300px',
                  padding: '12px',
                  border: '2px solid #dee2e6',
                  borderRadius: '6px',
                  fontSize: '16px'
                }}
                onKeyPress={(e) => e.key === 'Enter' && analyzeUrl()}
              />
              <button
                onClick={analyzeUrl}
                disabled={loading}
                style={{
                  padding: '12px 24px',
                  backgroundColor: loading ? '#6c757d' : '#007bff',
                  color: 'white',
                  border: 'none',
                  borderRadius: '6px',
                  cursor: loading ? 'not-allowed' : 'pointer',
                  fontSize: '16px',
                  fontWeight: 'bold',
                  minWidth: '120px'
                }}
              >
                {loading ? '🔄 Analyzing...' : '🔍 Analyze'}
              </button>
            </div>
          </div>

          {/* Single URL Results */}
          {result && (
            <div style={{
              padding: '25px',
              border: `3px solid ${getRiskColor(result.riskScore)}`,
              borderRadius: '12px',
              backgroundColor: result.isPhishing ? '#fff5f5' : '#f0fff4',
              marginBottom: '20px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', marginBottom: '20px' }}>
                <div style={{ fontSize: '48px', marginRight: '15px' }}>
                  {result.isPhishing ? '⚠️' : '✅'}
                </div>
                <div>
                  <h2 style={{ 
                    margin: '0 0 5px 0', 
                    color: result.isPhishing ? '#dc3545' : '#28a745' 
                  }}>
                    {result.isPhishing ? 'THREAT DETECTED' : 'SITE APPEARS SAFE'}
                  </h2>
                  <p style={{ margin: 0, color: '#6c757d', fontSize: '14px' }}>
                    Risk Level: <strong>{result.riskLevel}</strong> | 
                    Confidence: <strong>{result.confidence}%</strong>
                  </p>
                </div>
              </div>

              <div style={{ marginBottom: '20px' }}>
                <p><strong>🌐 URL:</strong> {result.url}</p>
                <p><strong>🏷️ Domain:</strong> {result.analysis.domain}</p>
                <p><strong>🔒 Security:</strong> {result.analysis.isSecure ? '✅ HTTPS' : '❌ HTTP'}</p>
                <p><strong>🤖 Detection Method:</strong> {result.method}</p>
              </div>

              {/* Risk Score */}
              <div style={{ marginBottom: '20px' }}>
                <h4>📊 Overall Risk Assessment</h4>
                <RiskMeter score={result.riskScore} label="Risk Score" />
              </div>

              {/* Detail Scores */}
              <div style={{ marginBottom: '20px' }}>
                <h4>🔍 Detailed Analysis</h4>
                <RiskMeter score={result.analysis.detailScores.typosquatting} label="Typosquatting Detection" />
                <RiskMeter score={result.analysis.detailScores.domainAnalysis} label="Domain Analysis" />
                <RiskMeter score={result.analysis.detailScores.urlStructure} label="URL Structure" />
                <RiskMeter score={result.analysis.detailScores.contentAnalysis} label="Content Analysis" />
                <RiskMeter score={result.analysis.detailScores.behavioralAnalysis} label="Behavioral Analysis" />
              </div>

              {/* Reasons */}
              <div style={{ marginBottom: '20px' }}>
                <h4>📋 Detection Reasons</h4>
                <ul style={{ paddingLeft: '20px' }}>
                  {result.reasons.map((reason, index) => (
                    <li key={index} style={{ marginBottom: '5px' }}>{reason}</li>
                  ))}
                </ul>
              </div>

              {/* Recommendation */}
              <div style={{
                padding: '15px',
                backgroundColor: result.isPhishing ? '#f8d7da' : '#d4edda',
                borderRadius: '6px',
                border: `1px solid ${result.isPhishing ? '#f5c6cb' : '#c3e6cb'}`
              }}>
                <strong>💡 Recommendation:</strong> {result.recommendation}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Bulk URL Tab */}
      {activeTab === 'bulk' && (
        <div>
          <div style={{ 
            marginBottom: '30px',
            padding: '20px',
            backgroundColor: '#f8f9fa',
            borderRadius: '8px'
          }}>
                        <h3 style={{ marginBottom: '15px', color: '#495057' }}>
              📊 Bulk URL Analysis (Max 10 URLs)
            </h3>
            <textarea
              value={bulkUrls}
              onChange={(e) => setBulkUrls(e.target.value)}
              placeholder="Enter URLs (one per line):&#10;https://example1.com&#10;https://example2.com&#10;https://suspicious-site.com"
              style={{
                width: '100%',
                height: '120px',
                padding: '12px',
                border: '2px solid #dee2e6',
                borderRadius: '6px',
                fontSize: '14px',
                fontFamily: 'monospace',
                resize: 'vertical'
              }}
            />
            <button
              onClick={analyzeBulkUrls}
              disabled={loading}
              style={{
                marginTop: '10px',
                padding: '12px 24px',
                backgroundColor: loading ? '#6c757d' : '#28a745',
                color: 'white',
                border: 'none',
                borderRadius: '6px',
                cursor: loading ? 'not-allowed' : 'pointer',
                fontSize: '16px',
                fontWeight: 'bold'
              }}
            >
              {loading ? '🔄 Analyzing...' : '📊 Analyze All URLs'}
            </button>
          </div>

          {/* Bulk Results */}
          {bulkResults.length > 0 && (
            <div style={{ marginBottom: '20px' }}>
              <h3 style={{ marginBottom: '20px', color: '#495057' }}>
                📋 Bulk Analysis Results ({bulkResults.length} URLs)
              </h3>
              <div style={{ display: 'grid', gap: '15px' }}>
                {bulkResults.map((result, index) => (
                  <div
                    key={index}
                    style={{
                      padding: '15px',
                      border: `2px solid ${getRiskColor(result.riskScore)}`,
                      borderRadius: '8px',
                      backgroundColor: result.isPhishing ? '#fff5f5' : '#f0fff4',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between'
                    }}
                  >
                    <div style={{ flex: 1 }}>
                      <div style={{ fontWeight: 'bold', marginBottom: '5px' }}>
                        {result.isPhishing ? '⚠️' : '✅'} {result.domain || result.url}
                      </div>
                      <div style={{ fontSize: '14px', color: '#6c757d' }}>
                        {result.url}
                      </div>
                    </div>
                    <div style={{ textAlign: 'right' }}>
                      <div style={{ 
                        fontSize: '18px', 
                        fontWeight: 'bold',
                        color: getRiskColor(result.riskScore)
                      }}>
                        {result.riskScore}%
                      </div>
                      <div style={{ 
                        fontSize: '12px', 
                        color: '#6c757d',
                        fontWeight: 'bold'
                      }}>
                        {result.riskLevel}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
              
              {/* Bulk Summary */}
              <div style={{
                marginTop: '20px',
                padding: '15px',
                backgroundColor: '#e9ecef',
                borderRadius: '8px'
              }}>
                <h4 style={{ margin: '0 0 10px 0' }}>📊 Summary</h4>
                <div style={{ display: 'flex', gap: '20px', flexWrap: 'wrap' }}>
                  <span>
                    <strong>Total:</strong> {bulkResults.length}
                  </span>
                  <span>
                    <strong>🔴 High Risk:</strong> {bulkResults.filter(r => r.riskScore >= 70).length}
                  </span>
                  <span>
                    <strong>🟡 Medium Risk:</strong> {bulkResults.filter(r => r.riskScore >= 40 && r.riskScore < 70).length}
                  </span>
                  <span>
                    <strong>🟢 Low Risk:</strong> {bulkResults.filter(r => r.riskScore < 40).length}
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Footer */}
      <div style={{
        marginTop: '40px',
        padding: '20px',
        backgroundColor: '#f8f9fa',
        borderRadius: '8px',
        textAlign: 'center',
        color: '#6c757d'
      }}>
        <p style={{ margin: '0 0 10px 0' }}>
          🛡️ <strong>PhishGuard AI</strong> - Powered by Advanced Machine Learning & Database Intelligence
        </p>
        <p style={{ margin: 0, fontSize: '14px' }}>
          🔄 Real-time threat detection • 📊 Historical analysis • 🎯 Continuous learning
        </p>
      </div>
    </div>
  );
};

export default PhishingDetector;
