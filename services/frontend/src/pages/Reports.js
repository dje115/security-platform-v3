import React, { useState, useEffect } from 'react';
import { FileText, Download, Trash2, Plus, Eye } from 'lucide-react';
import { reportsService, scansService } from '../services/api';
import toast from 'react-hot-toast';

const Reports = () => {
  const [reports, setReports] = useState([]);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showCreateModal, setShowCreateModal] = useState(false);

  useEffect(() => {
    loadReports();
  }, []);

  const loadReports = async () => {
    try {
      setLoading(true);
      const [reportsResponse, scansResponse] = await Promise.all([
        reportsService.getReports(),
        scansService.getScans()
      ]);
      setReports(reportsResponse.reports);
      setScans(scansResponse.scans.filter(scan => scan.status === 'completed'));
    } catch (error) {
      toast.error('Failed to load reports');
      console.error('Reports error:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateReport = async (reportData) => {
    try {
      await reportsService.createReport(reportData);
      toast.success('Report generation started');
      setShowCreateModal(false);
      loadReports();
    } catch (error) {
      toast.error('Failed to create report');
      console.error('Create report error:', error);
    }
  };

  const handleViewReport = async (reportId) => {
    try {
      // Open report in new tab with authentication
      const token = localStorage.getItem('token');
      const url = `${process.env.REACT_APP_API_URL || 'http://localhost:8000'}/api/reports/${reportId}/view`;
      
      // Fetch the report content with authentication
      const response = await fetch(url, {
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      
      if (response.ok) {
        const htmlContent = await response.text();
        
        // Create a new window and write the content properly
        const newWindow = window.open('', '_blank');
        
        // Write the complete HTML document
        newWindow.document.open();
        newWindow.document.write(htmlContent);
        newWindow.document.close();
        
        // Ensure the window is focused
        newWindow.focus();
      } else {
        toast.error('Failed to load report');
      }
    } catch (error) {
      toast.error('Failed to view report');
      console.error('View report error:', error);
    }
  };

  const handleDownloadReport = async (reportId) => {
    try {
      const blob = await reportsService.downloadReport(reportId);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `report-${reportId}.pdf`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      toast.error('Failed to download report');
      console.error('Download error:', error);
    }
  };

  const getStatusBadge = (status) => {
    const statusClasses = {
      generating: 'bg-yellow-100 text-yellow-800',
      completed: 'bg-green-100 text-green-800',
      failed: 'bg-red-100 text-red-800'
    };

    return (
      <span className={`badge ${statusClasses[status] || 'bg-gray-100 text-gray-800'}`}>
        {status}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Security Reports</h1>
          <p className="mt-1 text-sm text-gray-500">
            Generate and manage security assessment reports
          </p>
        </div>
        <button
          onClick={() => setShowCreateModal(true)}
          className="btn btn-primary flex items-center"
        >
          <Plus className="h-4 w-4 mr-2" />
          Generate Report
        </button>
      </div>

      {/* Reports Grid */}
      <div className="grid grid-cols-1 gap-6 sm:grid-cols-2 lg:grid-cols-3">
        {loading ? (
          <div className="col-span-full flex items-center justify-center h-32">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
          </div>
        ) : reports.length === 0 ? (
          <div className="col-span-full text-center py-12">
            <FileText className="h-12 w-12 text-gray-400 mx-auto mb-4" />
            <h3 className="text-lg font-medium text-gray-900 mb-2">No reports found</h3>
            <p className="text-gray-500 mb-4">Generate your first security report.</p>
            <button
              onClick={() => setShowCreateModal(true)}
              className="btn btn-primary"
            >
              Generate Report
            </button>
          </div>
        ) : (
          reports.map((report) => (
            <div key={report.id} className="card">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center">
                  <FileText className="h-8 w-8 text-blue-600 mr-3" />
                  <div>
                    <h3 className="text-lg font-medium text-gray-900">{report.title}</h3>
                    <p className="text-sm text-gray-500 capitalize">{report.report_type} Report</p>
                  </div>
                </div>
                {getStatusBadge(report.status)}
              </div>
              
              <div className="space-y-2 mb-4">
                <div className="flex justify-between text-sm">
                  <span className="text-gray-500">Format:</span>
                  <span className="text-gray-900 uppercase">{report.format}</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-gray-500">Created:</span>
                  <span className="text-gray-900">{new Date(report.created_at).toLocaleDateString()}</span>
                </div>
                {report.file_size && (
                  <div className="flex justify-between text-sm">
                    <span className="text-gray-500">Size:</span>
                    <span className="text-gray-900">{(report.file_size / 1024).toFixed(1)} KB</span>
                  </div>
                )}
              </div>

              <div className="flex space-x-2">
                {report.status === 'completed' && (
                  <button
                    onClick={() => handleDownloadReport(report.report_id)}
                    className="btn btn-primary flex-1 flex items-center justify-center"
                  >
                    <Download className="h-4 w-4 mr-2" />
                    Download
                  </button>
                )}
                <button 
                  onClick={() => handleViewReport(report.report_id)}
                  className="btn btn-secondary flex items-center justify-center"
                  title="View Report"
                >
                  <Eye className="h-4 w-4" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Create Report Modal */}
      {showCreateModal && (
        <CreateReportModal
          onClose={() => setShowCreateModal(false)}
          onSubmit={handleCreateReport}
          scans={scans}
        />
      )}
    </div>
  );
};

// Create Report Modal Component
const CreateReportModal = ({ onClose, onSubmit, scans }) => {
  const [formData, setFormData] = useState({
    scan_id: '',
    title: '',
    report_type: 'technical',
    format: 'pdf',
    include_ai_analysis: true,
    custom_notes: ''
  });

  const handleChange = (e) => {
    const { name, value, type, checked } = e.target;
    setFormData({
      ...formData,
      [name]: type === 'checkbox' ? checked : value,
    });
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    onSubmit(formData);
  };

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto">
      <div className="flex items-end justify-center min-h-screen pt-4 px-4 pb-20 text-center sm:block sm:p-0">
        <div className="fixed inset-0 bg-gray-500 bg-opacity-75 transition-opacity" onClick={onClose}></div>
        
        <div className="inline-block align-bottom bg-white rounded-lg text-left overflow-hidden shadow-xl transform transition-all sm:my-8 sm:align-middle sm:max-w-lg sm:w-full">
          <form onSubmit={handleSubmit}>
            <div className="bg-white px-4 pt-5 pb-4 sm:p-6 sm:pb-4">
              <div className="sm:flex sm:items-start">
                <div className="mt-3 text-center sm:mt-0 sm:text-left w-full">
                  <h3 className="text-lg leading-6 font-medium text-gray-900 mb-4">
                    Generate Security Report
                  </h3>
                  
                  <div className="space-y-4">
                    <div>
                      <label className="block text-sm font-medium text-gray-700 mb-1">
                        Select Scan
                      </label>
                      <select
                        name="scan_id"
                        value={formData.scan_id}
                        onChange={handleChange}
                        className="input"
                        required
                      >
                        <option value="">Choose a completed scan...</option>
                        {scans.map((scan) => (
                          <option key={scan.id} value={scan.id}>
                            {scan.name} - {scan.target} ({scan.scan_type})
                          </option>
                        ))}
                      </select>
                    </div>
                    
                    <div>
                      <label className="block text-sm font-medium text-gray-700 mb-1">
                        Report Title
                      </label>
                      <input
                        type="text"
                        name="title"
                        value={formData.title}
                        onChange={handleChange}
                        className="input"
                        placeholder="Enter report title"
                        required
                      />
                    </div>
                    
                    <div>
                      <label className="block text-sm font-medium text-gray-700 mb-1">
                        Report Type
                      </label>
                      <select
                        name="report_type"
                        value={formData.report_type}
                        onChange={handleChange}
                        className="input"
                      >
                        <option value="technical">Technical Report</option>
                        <option value="executive">Executive Report</option>
                        <option value="combined">Combined Report</option>
                      </select>
                    </div>
                    
                    <div>
                      <label className="block text-sm font-medium text-gray-700 mb-1">
                        Format
                      </label>
                      <select
                        name="format"
                        value={formData.format}
                        onChange={handleChange}
                        className="input"
                      >
                        <option value="pdf">PDF</option>
                        <option value="html">HTML</option>
                      </select>
                    </div>
                    
                    <div className="flex items-center">
                      <input
                        type="checkbox"
                        name="include_ai_analysis"
                        checked={formData.include_ai_analysis}
                        onChange={handleChange}
                        className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
                      />
                      <label className="ml-2 block text-sm text-gray-900">
                        Include AI Analysis
                      </label>
                    </div>
                    
                    <div>
                      <label className="block text-sm font-medium text-gray-700 mb-1">
                        Custom Notes (Optional)
                      </label>
                      <textarea
                        name="custom_notes"
                        value={formData.custom_notes}
                        onChange={handleChange}
                        className="input"
                        rows={3}
                        placeholder="Additional notes for the report"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </div>
            
            <div className="bg-gray-50 px-4 py-3 sm:px-6 sm:flex sm:flex-row-reverse">
              <button
                type="submit"
                className="btn btn-primary w-full sm:w-auto sm:ml-3"
              >
                Generate Report
              </button>
              <button
                type="button"
                onClick={onClose}
                className="btn btn-secondary w-full sm:w-auto mt-3 sm:mt-0"
              >
                Cancel
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};

export default Reports;
