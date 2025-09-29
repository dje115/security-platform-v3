import React from 'react';

const DeviceList = ({ devices, scanResults }) => {
  // Debug logging
  console.log('DeviceList - devices:', devices);
  console.log('DeviceList - scanResults:', scanResults);
  
  if (!devices || devices.length === 0) {
    return (
      <div className="bg-gray-50 rounded-lg p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4">Live Device List</h3>
        <p className="text-gray-500">No devices found in this scan.</p>
        <p className="text-xs text-gray-400 mt-2">Debug: devices={JSON.stringify(devices)}</p>
      </div>
    );
  }

  const getStatusColor = (device) => {
    if (device.state === 'error') return 'bg-red-100 text-red-800';
    if (device.ports && device.ports.length > 0) return 'bg-green-100 text-green-800';
    return 'bg-blue-100 text-blue-800';
  };

  const getStatusDot = (device) => {
    if (device.state === 'error') return 'bg-red-500';
    if (device.ports && device.ports.length > 0) return 'bg-green-500';
    return 'bg-blue-500';
  };

  const formatPingTime = (pingTime) => {
    if (!pingTime) return 'N/A';
    return `${Math.round(pingTime)} ms`;
  };

  const formatPorts = (ports) => {
    if (!ports || ports.length === 0) return 'No open ports';
    if (ports.length <= 3) {
      return ports.map(p => p.port).join(', ');
    }
    return `${ports.slice(0, 3).map(p => p.port).join(', ')} +${ports.length - 3} more`;
  };

  const getCVEInfo = (device) => {
    const cveAnalysis = device.cve_analysis || {};
    const totalCVEs = cveAnalysis.total_cves || 0;
    const riskScore = cveAnalysis.risk_score || 0;
    
    if (totalCVEs === 0) return { text: 'No CVEs', color: 'text-green-600' };
    if (riskScore >= 7) return { text: `${totalCVEs} CVEs (High Risk)`, color: 'text-red-600' };
    if (riskScore >= 4) return { text: `${totalCVEs} CVEs (Medium Risk)`, color: 'text-orange-600' };
    return { text: `${totalCVEs} CVEs (Low Risk)`, color: 'text-yellow-600' };
  };

  const getHVTInfo = (device) => {
    if (device && device.is_hvt) {
      const score = device.hvt_score || 0;
      const reasons = device.hvt_reasons || [];
      return {
        text: `HVT (${score})`,
        color: 'text-red-600 font-bold',
        tooltip: reasons.join(', ')
      };
    }
    return { text: 'Standard', color: 'text-gray-600' };
  };

  return (
    <div className="bg-white rounded-lg shadow-sm border border-gray-200">
      <div className="px-6 py-4 border-b border-gray-200">
        <h3 className="text-lg font-semibold text-gray-900">Live Device List</h3>
        <p className="text-sm text-gray-500 mt-1">
          {devices.length} device{devices.length !== 1 ? 's' : ''} found
        </p>
      </div>
      
      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-gray-200">
          <thead className="bg-gray-50">
            <tr>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Status
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                IP Address
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                MAC Address
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Vendor
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Hostname
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Ping
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Ports
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                CVE Status
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                HVT Status
              </th>
            </tr>
          </thead>
          <tbody className="bg-white divide-y divide-gray-200">
            {devices.map((device, index) => (
              <tr key={index} className="hover:bg-gray-50">
                <td className="px-6 py-4 whitespace-nowrap">
                  <div className="flex items-center">
                    <div className={`w-3 h-3 rounded-full mr-2 ${getStatusDot(device)}`}></div>
                    <span className={`inline-flex px-2 py-1 text-xs font-semibold rounded-full ${getStatusColor(device)}`}>
                      {device.state === 'error' ? 'Error' : 
                       device.ports && device.ports.length > 0 ? 'Open Ports' : 'Alive'}
                    </span>
                  </div>
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm font-mono text-gray-900">
                  {device.ip || device.hostname}
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm font-mono text-gray-900">
                  {device.mac_address || 'Unknown'}
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  {device.vendor || 'Unknown'}
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  {device.hostname && device.hostname !== device.ip ? device.hostname : 'N/A'}
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  {formatPingTime(device.ping_time)}
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  {formatPorts(device.ports)}
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm">
                  <span className={getCVEInfo(device).color}>
                    {getCVEInfo(device).text}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap text-sm">
                  <span 
                    className={getHVTInfo(device).color}
                    title={getHVTInfo(device).tooltip}
                  >
                    {getHVTInfo(device).text}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      
      {devices.length > 10 && (
        <div className="px-6 py-3 bg-gray-50 border-t border-gray-200">
          <p className="text-sm text-gray-500">
            Showing {devices.length} devices. Use the search functionality to filter results.
          </p>
        </div>
      )}
    </div>
  );
};

export default DeviceList;
