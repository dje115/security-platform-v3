import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, Clock, Target, Shield, AlertTriangle, CheckCircle, XCircle, Activity, Server, Globe, Database, FileText } from 'lucide-react';
import { scansService } from '../services/api';
import DeviceList from '../components/DeviceList';
import toast from 'react-hot-toast';

const ScanDetails = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [scanResults, setScanResults] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState(null);

  useEffect(() => {
    if (scanId) {
      loadScanDetails();
    }
  }, [scanId]);

  const loadScanDetails = async () => {
    try {
      setLoading(true);
      const detailedData = await scansService.getDetailedScan(scanId);
      
      // The API returns the scan data directly, not nested under 'scan'
      setScan(detailedData);
      setVulnerabilities(detailedData.vulnerabilities_detected || []);
      setScanResults(detailedData.scan_results || {});
      setAiAnalysis(detailedData.risk_assessment || null);
      
      // Load AI analysis if scan is completed
      if (detailedData.status === 'completed') {
        try {
          const aiData = await scansService.getAIAnalysis(scanId);
          setAiAnalysis(aiData);
        } catch (aiError) {
          console.warn('AI analysis not available:', aiError);
          // Keep existing risk assessment as fallback
        }
      }
      
    } catch (error) {
      toast.error('Failed to load scan details');
      console.error('Scan details error:', error);
    } finally {
      setLoading(false);
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'completed':
        return <CheckCircle className="h-5 w-5 text-green-500" />;
      case 'running':
        return <Activity className="h-5 w-5 text-blue-500 animate-pulse" />;
      case 'pending':
        return <Clock className="h-5 w-5 text-yellow-500" />;
      case 'failed':
        return <XCircle className="h-5 w-5 text-red-500" />;
      default:
        return <Clock className="h-5 w-5 text-gray-500" />;
    }
  };

  const getStatusColor = (status) => {
    switch (status) {
      case 'completed':
        return 'bg-green-100 text-green-800';
      case 'running':
        return 'bg-blue-100 text-blue-800';
      case 'pending':
        return 'bg-yellow-100 text-yellow-800';
      case 'failed':
        return 'bg-red-100 text-red-800';
      default:
        return 'bg-gray-100 text-gray-800';
    }
  };

  const getScanTypeIcon = (scanType) => {
    switch (scanType) {
      case 'network':
        return <Server className="h-5 w-5 text-blue-600" />;
      case 'web':
        return <Globe className="h-5 w-5 text-green-600" />;
      case 'wordpress':
        return <Database className="h-5 w-5 text-purple-600" />;
      case 'blackarch':
      case 'penetration':
        return <Shield className="h-5 w-5 text-red-600" />;
      default:
        return <Target className="h-5 w-5 text-gray-600" />;
    }
  };

  const formatDate = (dateString) => {
    if (!dateString) return 'N/A';
    return new Date(dateString).toLocaleString();
  };

  const getRiskLevel = (score) => {
    if (score >= 8) return { level: 'Critical', color: 'text-red-600 bg-red-100' };
    if (score >= 6) return { level: 'High', color: 'text-orange-600 bg-orange-100' };
    if (score >= 4) return { level: 'Medium', color: 'text-yellow-600 bg-yellow-100' };
    if (score >= 2) return { level: 'Low', color: 'text-blue-600 bg-blue-100' };
    return { level: 'Info', color: 'text-gray-600 bg-gray-100' };
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="text-center py-12">
        <XCircle className="h-12 w-12 text-red-500 mx-auto mb-4" />
        <h3 className="text-lg font-medium text-gray-900 mb-2">Scan not found</h3>
        <p className="text-gray-500 mb-4">The requested scan could not be found.</p>
        <button
          onClick={() => navigate('/scans')}
          className="btn btn-primary"
        >
          Back to Scans
        </button>
      </div>
    );
  }

  const riskInfo = getRiskLevel(scan.risk_score);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-4">
          <button
            onClick={() => navigate('/scans')}
            className="p-2 hover:bg-gray-100 rounded-lg transition-colors"
          >
            <ArrowLeft className="h-5 w-5 text-gray-600" />
          </button>
          <div>
            <h1 className="text-2xl font-bold text-gray-900">{scan.name}</h1>
            <p className="text-sm text-gray-500">Scan ID: {scan.scan_id}</p>
          </div>
        </div>
        <div className="flex items-center space-x-2">
          {getStatusIcon(scan.status)}
          <span className={`px-3 py-1 rounded-full text-sm font-medium ${getStatusColor(scan.status)}`}>
            {scan.status.charAt(0).toUpperCase() + scan.status.slice(1)}
          </span>
        </div>
      </div>

      {/* Scan Overview */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Basic Info */}
        <div className="card">
          <h3 className="text-lg font-medium text-gray-900 mb-4">Scan Information</h3>
          <div className="space-y-3">
            <div className="flex items-center">
              <Target className="h-4 w-4 text-gray-400 mr-3" />
              <span className="text-sm text-gray-500">Target:</span>
              <span className="text-sm font-medium text-gray-900 ml-2">{scan.target}</span>
            </div>
            <div className="flex items-center">
              {getScanTypeIcon(scan.scan_type)}
              <span className="text-sm text-gray-500 ml-3">Type:</span>
              <span className="text-sm font-medium text-gray-900 ml-2 capitalize">{scan.scan_type}</span>
            </div>
            <div className="flex items-center">
              <Clock className="h-4 w-4 text-gray-400 mr-3" />
              <span className="text-sm text-gray-500">Created:</span>
              <span className="text-sm font-medium text-gray-900 ml-2">{formatDate(scan.created_at)}</span>
            </div>
            {scan.completed_at && (
              <div className="flex items-center">
                <CheckCircle className="h-4 w-4 text-gray-400 mr-3" />
                <span className="text-sm text-gray-500">Completed:</span>
                <span className="text-sm font-medium text-gray-900 ml-2">{formatDate(scan.completed_at)}</span>
              </div>
            )}
          </div>
        </div>

        {/* Results Summary */}
        <div className="card">
          <h3 className="text-lg font-medium text-gray-900 mb-4">Results Summary</h3>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm text-gray-500">Devices Found:</span>
              <span className="text-sm font-medium text-gray-900">{scan.devices_found}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-sm text-gray-500">Vulnerabilities:</span>
              <span className="text-sm font-medium text-gray-900">{scan.vulnerabilities_found}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-sm text-gray-500">Risk Score:</span>
              <span className={`px-2 py-1 rounded text-xs font-medium ${riskInfo.color}`}>
                {scan.risk_score} ({riskInfo.level})
              </span>
            </div>
          </div>
        </div>

        {/* Risk Assessment */}
        <div className="card">
          <h3 className="text-lg font-medium text-gray-900 mb-4">Risk Assessment</h3>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm text-gray-500">Overall Risk:</span>
              <span className={`px-2 py-1 rounded text-xs font-medium ${riskInfo.color}`}>
                {riskInfo.level}
              </span>
            </div>
            <div className="w-full bg-gray-200 rounded-full h-2">
              <div 
                className={`h-2 rounded-full ${
                  scan.risk_score >= 8 ? 'bg-red-500' :
                  scan.risk_score >= 6 ? 'bg-orange-500' :
                  scan.risk_score >= 4 ? 'bg-yellow-500' :
                  scan.risk_score >= 2 ? 'bg-blue-500' : 'bg-gray-500'
                }`}
                style={{ width: `${(scan.risk_score / 10) * 100}%` }}
              ></div>
            </div>
            <p className="text-xs text-gray-500">
              Score: {scan.risk_score}/10
            </p>
          </div>
        </div>
      </div>

      {/* Detailed Results */}
      <div className="card">
        <h3 className="text-lg font-medium text-gray-900 mb-4">Detailed Results</h3>
        {scan.status === 'running' ? (
          <div className="text-center py-8">
            <Activity className="h-8 w-8 text-blue-500 mx-auto mb-4 animate-pulse" />
            <p className="text-gray-500">Scan is currently running...</p>
            <p className="text-sm text-gray-400 mt-2">This may take several minutes to complete.</p>
          </div>
        ) : scan.status === 'completed' ? (
          <div className="space-y-6">
            {/* Open Ports */}
            {scan.open_ports && scan.open_ports.length > 0 && (
              <div>
                <h4 className="text-md font-medium text-gray-800 mb-3">Open Ports</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {scan.open_ports.map((port, index) => (
                    <div key={index} className="border rounded-lg p-3 bg-blue-50">
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-medium text-gray-900">Port {port.port}/{port.protocol}</span>
                        <span className="text-xs bg-green-100 text-green-800 px-2 py-1 rounded">
                          {port.state}
                        </span>
                      </div>
                      <div className="text-sm text-gray-600">
                        <div>IP: {port.ip}</div>
                        <div>Service: {port.service || 'Unknown'}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Services Detected */}
            {scan.services_detected && scan.services_detected.length > 0 && (
              <div>
                <h4 className="text-md font-medium text-gray-800 mb-3">Services Detected</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {scan.services_detected.map((service, index) => (
                    <div key={index} className="border rounded-lg p-3 bg-green-50">
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-medium text-gray-900">{service.service}</span>
                        <span className="text-xs bg-blue-100 text-blue-800 px-2 py-1 rounded">
                          {service.version || 'Unknown Version'}
                        </span>
                      </div>
                      <div className="text-sm text-gray-600">
                        <div>Port: {service.port}/{service.protocol}</div>
                        <div>State: {service.state}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Vulnerabilities */}
            {vulnerabilities && vulnerabilities.length > 0 ? (
              <div>
                <h4 className="text-md font-medium text-gray-800 mb-3">Vulnerabilities Found</h4>
                {vulnerabilities.map((vuln, index) => (
                  <div key={index} className="border rounded-lg p-4 bg-gray-50">
                    <div className="flex items-start justify-between mb-2">
                      <h5 className="font-medium text-gray-900">{vuln.title}</h5>
                      <span className={`px-2 py-1 rounded text-xs font-medium ${
                        vuln.severity === 'high' ? 'bg-red-100 text-red-800' :
                        vuln.severity === 'medium' ? 'bg-yellow-100 text-yellow-800' :
                        vuln.severity === 'low' ? 'bg-green-100 text-green-800' :
                        'bg-blue-100 text-blue-800'
                      }`}>
                        {vuln.severity}
                      </span>
                    </div>
                    <p className="text-sm text-gray-600 mb-2">{vuln.description}</p>
                    {vuln.evidence && (
                      <details className="mt-2">
                        <summary className="text-sm text-gray-500 cursor-pointer hover:text-gray-700">
                          View Evidence
                        </summary>
                        <pre className="mt-2 text-xs bg-gray-100 p-2 rounded overflow-x-auto">
                          {vuln.evidence}
                        </pre>
                      </details>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-center py-8">
                <CheckCircle className="h-8 w-8 text-green-500 mx-auto mb-4" />
                <p className="text-gray-500">No vulnerabilities found</p>
                <p className="text-sm text-gray-400 mt-2">The scan completed successfully with no security issues detected.</p>
              </div>
            )}
          </div>
        ) : scan.status === 'failed' ? (
          <div className="text-center py-8">
            <XCircle className="h-8 w-8 text-red-500 mx-auto mb-4" />
            <p className="text-red-600 font-medium">Scan Failed</p>
            {scan.error_message && (
              <p className="text-sm text-gray-500 mt-2">{scan.error_message}</p>
            )}
          </div>
        ) : (
          <div className="text-center py-8">
            <Clock className="h-8 w-8 text-yellow-500 mx-auto mb-4" />
            <p className="text-gray-500">Scan is pending</p>
            <p className="text-sm text-gray-400 mt-2">Waiting to start...</p>
          </div>
        )}
      </div>

      {/* AI Analysis */}
      {aiAnalysis && (
        <div className="card">
          <h3 className="text-lg font-medium text-gray-900 mb-4">AI Risk Analysis</h3>
          <div className="space-y-4">
            <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
              <h4 className="font-medium text-blue-900 mb-2">Risk Interpretation</h4>
              <p className="text-sm text-blue-800">{aiAnalysis.risk_interpretation}</p>
            </div>
            
            <div className="bg-orange-50 border border-orange-200 rounded-lg p-4">
              <h4 className="font-medium text-orange-900 mb-2">Real-World Impact</h4>
              <p className="text-sm text-orange-800">{aiAnalysis.real_world_impact}</p>
            </div>
            
            <div className="bg-purple-50 border border-purple-200 rounded-lg p-4">
              <h4 className="font-medium text-purple-900 mb-2">Business Implications</h4>
              <p className="text-sm text-purple-800">{aiAnalysis.business_implications}</p>
            </div>
            
            {aiAnalysis.threat_scenarios && aiAnalysis.threat_scenarios.length > 0 && (
              <div className="bg-red-50 border border-red-200 rounded-lg p-4">
                <h4 className="font-medium text-red-900 mb-2">Threat Scenarios</h4>
                <ul className="text-sm text-red-800 space-y-1">
                  {aiAnalysis.threat_scenarios.map((scenario, index) => (
                    <li key={index} className="flex items-start">
                      <span className="text-red-600 mr-2">•</span>
                      {scenario}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            
            <div className="bg-green-50 border border-green-200 rounded-lg p-4">
              <h4 className="font-medium text-green-900 mb-2">Mitigation Priority</h4>
              <p className="text-sm text-green-800">{aiAnalysis.mitigation_priority}</p>
            </div>
          </div>
        </div>
      )}

      {/* Live Device List */}
      {scan && scan.status === 'completed' && scanResults && (
        <div className="mt-8">
          <DeviceList 
            devices={Object.values(scanResults).filter(device => device && device.state !== 'error')}
            scanResults={scanResults}
          />
        </div>
      )}
    </div>
  );
};

export default ScanDetails;
