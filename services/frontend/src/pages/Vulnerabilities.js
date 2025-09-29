import React, { useState, useEffect } from 'react';
import { AlertTriangle, Filter, Eye, CheckCircle, XCircle } from 'lucide-react';
import { vulnerabilitiesService } from '../services/api';
import toast from 'react-hot-toast';

const Vulnerabilities = () => {
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({
    severity: '',
    status: '',
    page: 1,
    size: 20
  });
  const [pagination, setPagination] = useState({
    total: 0,
    page: 1,
    size: 20
  });

  useEffect(() => {
    loadVulnerabilities();
  }, [filters]);

  const loadVulnerabilities = async () => {
    try {
      setLoading(true);
      const response = await vulnerabilitiesService.getVulnerabilities(filters);
      setVulnerabilities(response.vulnerabilities);
      setPagination({
        total: response.total,
        page: response.page,
        size: response.size
      });
    } catch (error) {
      toast.error('Failed to load vulnerabilities');
      console.error('Vulnerabilities error:', error);
    } finally {
      setLoading(false);
    }
  };

  const getSeverityBadge = (severity) => {
    const severityClasses = {
      critical: 'badge-critical',
      high: 'badge-high',
      medium: 'badge-medium',
      low: 'badge-low',
      info: 'badge-info'
    };

    return (
      <span className={`badge ${severityClasses[severity.toLowerCase()] || 'badge-info'}`}>
        {severity}
      </span>
    );
  };

  const getStatusBadge = (status) => {
    const statusClasses = {
      open: 'bg-red-100 text-red-800',
      verified: 'bg-orange-100 text-orange-800',
      false_positive: 'bg-gray-100 text-gray-800',
      fixed: 'bg-green-100 text-green-800'
    };

    return (
      <span className={`badge ${statusClasses[status] || 'bg-gray-100 text-gray-800'}`}>
        {status.replace('_', ' ')}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Vulnerabilities</h1>
        <p className="mt-1 text-sm text-gray-500">
          Security findings and vulnerability management
        </p>
      </div>

      {/* Filters */}
      <div className="card">
        <div className="flex items-center space-x-4">
          <Filter className="h-5 w-5 text-gray-400" />
          <select
            value={filters.severity}
            onChange={(e) => setFilters({ ...filters, severity: e.target.value, page: 1 })}
            className="input w-auto"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Info">Info</option>
          </select>
          <select
            value={filters.status}
            onChange={(e) => setFilters({ ...filters, status: e.target.value, page: 1 })}
            className="input w-auto"
          >
            <option value="">All Status</option>
            <option value="open">Open</option>
            <option value="verified">Verified</option>
            <option value="false_positive">False Positive</option>
            <option value="fixed">Fixed</option>
          </select>
        </div>
      </div>

      {/* Vulnerabilities Table */}
      <div className="card">
        {loading ? (
          <div className="flex items-center justify-center h-32">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
          </div>
        ) : vulnerabilities.length === 0 ? (
          <div className="text-center py-12">
            <AlertTriangle className="h-12 w-12 text-gray-400 mx-auto mb-4" />
            <h3 className="text-lg font-medium text-gray-900 mb-2">No vulnerabilities found</h3>
            <p className="text-gray-500">Run some scans to discover security vulnerabilities.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Vulnerability
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Severity
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    CVE
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Status
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    CVSS Score
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Discovered
                  </th>
                  <th className="px-6 py-3 text-right text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {vulnerabilities.map((vuln) => (
                  <tr key={vuln.id} className="hover:bg-gray-50">
                    <td className="px-6 py-4">
                      <div className="text-sm font-medium text-gray-900">{vuln.title}</div>
                      <div className="text-sm text-gray-500 truncate max-w-xs">{vuln.description}</div>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      {getSeverityBadge(vuln.severity)}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                      {vuln.cve_id || '-'}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      {getStatusBadge(vuln.status)}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                      {vuln.cvss_score ? vuln.cvss_score.toFixed(1) : '-'}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {new Date(vuln.discovered_at).toLocaleDateString()}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-right text-sm font-medium">
                      <button className="text-blue-600 hover:text-blue-900">
                        <Eye className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default Vulnerabilities;
