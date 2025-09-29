import React, { useState } from 'react';
import { 
  Server, Globe, Database, Shield, Lock, Search, 
  Network, Bug, Virus, CheckCircle, Wifi, Users, 
  Mail, Eye, Plus, X 
} from 'lucide-react';

const ScanTypeSelector = ({ onSelect, onClose }) => {
  const [selectedType, setSelectedType] = useState(null);

  const scanTypes = [
    {
      id: 'network',
      name: 'Network Scan',
      description: 'Comprehensive network discovery and port scanning',
      icon: Server,
      color: 'text-blue-600',
      bgColor: 'bg-blue-50',
      requirements: ['Target IP or range', 'Scan intensity level']
    },
    {
      id: 'web',
      name: 'Web Application Scan',
      description: 'Web application security assessment and vulnerability testing',
      icon: Globe,
      color: 'text-green-600',
      bgColor: 'bg-green-50',
      requirements: ['Target URL', 'Authentication credentials (optional)']
    },
    {
      id: 'wordpress',
      name: 'WordPress Security Scan',
      description: 'WordPress-specific security assessment and plugin analysis',
      icon: Database,
      color: 'text-purple-600',
      bgColor: 'bg-purple-50',
      requirements: ['WordPress URL', 'Admin credentials (optional)']
    },
    {
      id: 'blackarch',
      name: 'BlackArch Security Assessment',
      description: 'Comprehensive penetration testing with advanced tools',
      icon: Shield,
      color: 'text-red-600',
      bgColor: 'bg-red-50',
      requirements: ['Target IP/URL', 'Scan scope', 'Tool selection']
    },
    {
      id: 'penetration',
      name: 'Penetration Test',
      description: 'Full penetration testing with exploitation attempts',
      icon: Shield,
      color: 'text-red-600',
      bgColor: 'bg-red-50',
      requirements: ['Target IP/URL', 'Authorization level', 'Scope definition']
    },
    {
      id: 'ssl',
      name: 'SSL/TLS Security Scan',
      description: 'SSL certificate analysis and TLS configuration assessment',
      icon: Lock,
      color: 'text-yellow-600',
      bgColor: 'bg-yellow-50',
      requirements: ['Target domain', 'Port number (optional)']
    },
    {
      id: 'dns',
      name: 'DNS Enumeration',
      description: 'DNS record analysis and domain information gathering',
      icon: Search,
      color: 'text-indigo-600',
      bgColor: 'bg-indigo-50',
      requirements: ['Target domain', 'Record types to check']
    },
    {
      id: 'subdomain',
      name: 'Subdomain Discovery',
      description: 'Subdomain enumeration and discovery',
      icon: Network,
      color: 'text-cyan-600',
      bgColor: 'bg-cyan-50',
      requirements: ['Target domain', 'Wordlist selection']
    },
    {
      id: 'port',
      name: 'Port Scan Analysis',
      description: 'Detailed port scanning and service identification',
      icon: Network,
      color: 'text-teal-600',
      bgColor: 'bg-teal-50',
      requirements: ['Target IP', 'Port range', 'Scan type']
    },
    {
      id: 'vulnerability',
      name: 'Vulnerability Assessment',
      description: 'Comprehensive vulnerability scanning and analysis',
      icon: Bug,
      color: 'text-orange-600',
      bgColor: 'bg-orange-50',
      requirements: ['Target IP/URL', 'Vulnerability database', 'Scan depth']
    },
    {
      id: 'malware',
      name: 'Malware Analysis',
      description: 'Malware detection and analysis',
      icon: Virus,
      color: 'text-red-600',
      bgColor: 'bg-red-50',
      requirements: ['Target file/URL', 'Analysis type', 'Sandbox environment']
    },
    {
      id: 'compliance',
      name: 'Compliance Audit',
      description: 'Security compliance assessment and reporting',
      icon: CheckCircle,
      color: 'text-green-600',
      bgColor: 'bg-green-50',
      requirements: ['Target system', 'Compliance framework', 'Audit scope']
    },
    {
      id: 'wireless',
      name: 'Wireless Security Scan',
      description: 'Wireless network security assessment',
      icon: Wifi,
      color: 'text-blue-600',
      bgColor: 'bg-blue-50',
      requirements: ['Wireless interface', 'Scan area', 'Encryption types']
    },
    {
      id: 'social',
      name: 'Social Engineering Assessment',
      description: 'Social engineering vulnerability assessment',
      icon: Users,
      color: 'text-pink-600',
      bgColor: 'bg-pink-50',
      requirements: ['Target organization', 'Assessment type', 'Scope definition']
    },
    {
      id: 'phishing',
      name: 'Phishing Analysis',
      description: 'Phishing threat analysis and detection',
      icon: Mail,
      color: 'text-red-600',
      bgColor: 'bg-red-50',
      requirements: ['Target email/URL', 'Analysis depth', 'Threat intelligence']
    },
    {
      id: 'osint',
      name: 'OSINT Gathering',
      description: 'Open source intelligence gathering and analysis',
      icon: Eye,
      color: 'text-gray-600',
      bgColor: 'bg-gray-50',
      requirements: ['Target entity', 'Information sources', 'Gathering scope']
    }
  ];

  const handleSelect = (scanType) => {
    setSelectedType(scanType);
  };

  const handleConfirm = () => {
    if (selectedType) {
      onSelect(selectedType);
    }
  };

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto">
      <div className="flex items-end justify-center min-h-screen pt-4 px-4 pb-20 text-center sm:block sm:p-0">
        <div className="fixed inset-0 bg-gray-500 bg-opacity-75 transition-opacity" onClick={onClose}></div>
        
        <div className="inline-block align-bottom bg-white rounded-lg text-left overflow-hidden shadow-xl transform transition-all sm:my-8 sm:align-middle sm:max-w-4xl sm:w-full">
          <div className="bg-white px-4 pt-5 pb-4 sm:p-6 sm:pb-4">
            <div className="flex justify-between items-center mb-6">
              <h3 className="text-lg leading-6 font-medium text-gray-900">
                Select Scan Type
              </h3>
              <button
                onClick={onClose}
                className="text-gray-400 hover:text-gray-600"
              >
                <X className="h-6 w-6" />
              </button>
            </div>
            
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {scanTypes.map((scanType) => {
                const IconComponent = scanType.icon;
                const isSelected = selectedType?.id === scanType.id;
                
                return (
                  <div
                    key={scanType.id}
                    onClick={() => handleSelect(scanType)}
                    className={`relative p-4 border-2 rounded-lg cursor-pointer transition-all hover:shadow-md ${
                      isSelected 
                        ? 'border-blue-500 bg-blue-50' 
                        : 'border-gray-200 hover:border-gray-300'
                    }`}
                  >
                    <div className="flex items-start">
                      <div className={`p-2 rounded-lg ${scanType.bgColor}`}>
                        <IconComponent className={`h-6 w-6 ${scanType.color}`} />
                      </div>
                      <div className="ml-3 flex-1">
                        <h4 className="text-sm font-medium text-gray-900">
                          {scanType.name}
                        </h4>
                        <p className="text-xs text-gray-500 mt-1">
                          {scanType.description}
                        </p>
                        <div className="mt-2">
                          <p className="text-xs font-medium text-gray-700 mb-1">
                            Requirements:
                          </p>
                          <ul className="text-xs text-gray-500 space-y-1">
                            {scanType.requirements.map((req, index) => (
                              <li key={index} className="flex items-center">
                                <span className="w-1 h-1 bg-gray-400 rounded-full mr-2"></span>
                                {req}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </div>
                    {isSelected && (
                      <div className="absolute top-2 right-2">
                        <div className="w-6 h-6 bg-blue-500 rounded-full flex items-center justify-center">
                          <CheckCircle className="h-4 w-4 text-white" />
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
          
          <div className="bg-gray-50 px-4 py-3 sm:px-6 sm:flex sm:flex-row-reverse">
            <button
              onClick={handleConfirm}
              disabled={!selectedType}
              className="btn btn-primary w-full sm:w-auto sm:ml-3 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Continue with {selectedType?.name || 'Scan Type'}
            </button>
            <button
              onClick={onClose}
              className="btn btn-secondary w-full sm:w-auto mt-3 sm:mt-0"
            >
              Cancel
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ScanTypeSelector;
