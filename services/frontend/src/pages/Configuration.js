import React, { useState, useEffect } from 'react';
import { Settings, Plus, Trash2, Network, Globe, CheckCircle, XCircle, AlertCircle, Key, Brain, Database, Server } from 'lucide-react';
import { configService } from '../services/api';
import toast from 'react-hot-toast';

const Configuration = () => {
  const [allowedNetworks, setAllowedNetworks] = useState([]);
  const [allowedDomains, setAllowedDomains] = useState([]);
  const [systemInfo, setSystemInfo] = useState(null);
  const [features, setFeatures] = useState([]);
  const [aiConfig, setAiConfig] = useState(null);
  const [loading, setLoading] = useState(true);
  const [showNetworkModal, setShowNetworkModal] = useState(false);
  const [showDomainModal, setShowDomainModal] = useState(false);
  const [showAIModal, setShowAIModal] = useState(false);
  const [selectedFeature, setSelectedFeature] = useState(null);

  useEffect(() => {
    loadConfiguration();
  }, []);

  const loadConfiguration = async () => {
    try {
      setLoading(true);
      const [networksData, domainsData, systemData, featuresData, aiData] = await Promise.all([
        configService.getAllowedNetworks(),
        configService.getAllowedDomains(),
        configService.getSystemInfo(),
        configService.getFeatures(),
        configService.getAIConfig()
      ]);

      setAllowedNetworks(networksData);
      setAllowedDomains(domainsData);
      setSystemInfo(systemData);
      setFeatures(featuresData);
      setAiConfig(aiData);
    } catch (error) {
      toast.error('Failed to load configuration');
      console.error('Configuration error:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleAddNetwork = async (networkData) => {
    try {
      await configService.createAllowedNetwork(networkData);
      toast.success('Network added successfully');
      setShowNetworkModal(false);
      loadConfiguration();
    } catch (error) {
      toast.error('Failed to add network');
      console.error('Add network error:', error);
    }
  };

  const handleAddDomain = async (domainData) => {
    try {
      await configService.createAllowedDomain(domainData);
      toast.success('Domain added successfully');
      setShowDomainModal(false);
      loadConfiguration();
    } catch (error) {
      toast.error('Failed to add domain');
      console.error('Add domain error:', error);
    }
  };

  const handleDeleteNetwork = async (networkId) => {
    if (!window.confirm('Are you sure you want to delete this network?')) {
      return;
    }

    try {
      await configService.deleteAllowedNetwork(networkId);
      toast.success('Network deleted successfully');
      loadConfiguration();
    } catch (error) {
      toast.error('Failed to delete network');
      console.error('Delete network error:', error);
    }
  };

  const handleDeleteDomain = async (domainId) => {
    if (!window.confirm('Are you sure you want to delete this domain?')) {
      return;
    }

    try {
      await configService.deleteAllowedDomain(domainId);
      toast.success('Domain deleted successfully');
      loadConfiguration();
    } catch (error) {
      toast.error('Failed to delete domain');
      console.error('Delete domain error:', error);
    }
  };

  const handleAIConfig = async (configData) => {
    try {
      await configService.updateAIConfig(configData);
      toast.success('AI configuration updated successfully');
      setShowAIModal(false);
      loadConfiguration();
    } catch (error) {
      toast.error('Failed to update AI configuration');
      console.error('AI config error:', error);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Configuration</h1>
        <p className="mt-1 text-sm text-gray-500">
          Manage system settings and allowed targets
        </p>
      </div>

      {/* System Information */}
      <div className="card">
        <h3 className="text-lg font-medium text-gray-900 mb-4">System Information</h3>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <dt className="text-sm font-medium text-gray-500">Version</dt>
            <dd className="mt-1 text-sm text-gray-900">{systemInfo?.system_version}</dd>
          </div>
          <div>
            <dt className="text-sm font-medium text-gray-500">Allowed Networks</dt>
            <dd className="mt-1 text-sm text-gray-900">{systemInfo?.allowed_networks_count}</dd>
          </div>
          <div>
            <dt className="text-sm font-medium text-gray-500">Allowed Domains</dt>
            <dd className="mt-1 text-sm text-gray-900">{systemInfo?.allowed_domains_count}</dd>
          </div>
          <div>
            <dt className="text-sm font-medium text-gray-500">Your Scans</dt>
            <dd className="mt-1 text-sm text-gray-900">{systemInfo?.user_scans_count}</dd>
          </div>
        </div>
      </div>

      {/* Allowed Networks */}
      <div className="card">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-lg font-medium text-gray-900">Allowed Networks</h3>
          <button
            onClick={() => setShowNetworkModal(true)}
            className="btn btn-primary flex items-center"
          >
            <Plus className="h-4 w-4 mr-2" />
            Add Network
          </button>
        </div>
        
        <div className="space-y-3">
          {allowedNetworks.map((network) => (
            <div key={network.id} className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
              <div className="flex items-center">
                <Network className="h-5 w-5 text-blue-600 mr-3" />
                <div>
                  <div className="text-sm font-medium text-gray-900">{network.network}</div>
                  {network.description && (
                    <div className="text-sm text-gray-500">{network.description}</div>
                  )}
                </div>
              </div>
              <button
                onClick={() => handleDeleteNetwork(network.id)}
                className="text-red-600 hover:text-red-900"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Allowed Domains */}
      <div className="card">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-lg font-medium text-gray-900">Allowed Domains</h3>
          <button
            onClick={() => setShowDomainModal(true)}
            className="btn btn-primary flex items-center"
          >
            <Plus className="h-4 w-4 mr-2" />
            Add Domain
          </button>
        </div>
        
        <div className="space-y-3">
          {allowedDomains.map((domain) => (
            <div key={domain.id} className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
              <div className="flex items-center">
                <Globe className="h-5 w-5 text-green-600 mr-3" />
                <div>
                  <div className="text-sm font-medium text-gray-900">{domain.domain}</div>
                  {domain.description && (
                    <div className="text-sm text-gray-500">{domain.description}</div>
                  )}
                </div>
              </div>
              <button
                onClick={() => handleDeleteDomain(domain.id)}
                className="text-red-600 hover:text-red-900"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* AI Configuration */}
      <div className="card">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-lg font-medium text-gray-900">AI Integration</h3>
          <button
            onClick={() => setShowAIModal(true)}
            className="btn btn-primary flex items-center"
          >
            <Key className="h-4 w-4 mr-2" />
            Configure AI
          </button>
        </div>
        
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="flex items-center p-3 bg-gray-50 rounded-lg">
            <Brain className="h-5 w-5 text-purple-600 mr-3" />
            <div className="flex-1">
              <div className="text-sm font-medium text-gray-900">OpenAI GPT</div>
              <div className="text-sm text-gray-500">
                {aiConfig?.openai_enabled ? 'Configured' : 'Not configured'}
              </div>
            </div>
            <div className={`w-3 h-3 rounded-full ${aiConfig?.openai_enabled ? 'bg-green-500' : 'bg-gray-300'}`}></div>
          </div>
          
          <div className="flex items-center p-3 bg-gray-50 rounded-lg">
            <Brain className="h-5 w-5 text-orange-600 mr-3" />
            <div className="flex-1">
              <div className="text-sm font-medium text-gray-900">Anthropic Claude</div>
              <div className="text-sm text-gray-500">
                {aiConfig?.anthropic_enabled ? 'Configured' : 'Not configured'}
              </div>
            </div>
            <div className={`w-3 h-3 rounded-full ${aiConfig?.anthropic_enabled ? 'bg-green-500' : 'bg-gray-300'}`}></div>
          </div>
        </div>
      </div>

      {/* System Features */}
      <div className="card">
        <h3 className="text-lg font-medium text-gray-900 mb-4">System Features</h3>
        <div className="grid grid-cols-1 gap-3">
          {features.map((feature) => (
            <div 
              key={feature.name} 
              className={`flex items-center justify-between p-3 rounded-lg cursor-pointer transition-colors ${
                feature.status === 'working' ? 'bg-green-50 hover:bg-green-100' :
                feature.status === 'not_configured' ? 'bg-gray-50 hover:bg-gray-100' :
                'bg-red-50 hover:bg-red-100'
              }`}
              onClick={() => feature.debug_info && setSelectedFeature(feature)}
            >
              <div className="flex items-center">
                {feature.name.includes('Scanner') && <Server className="h-5 w-5 text-blue-600 mr-3" />}
                {feature.name.includes('AI') && <Brain className="h-5 w-5 text-purple-600 mr-3" />}
                {feature.name.includes('Database') && <Database className="h-5 w-5 text-green-600 mr-3" />}
                {feature.name.includes('Cache') && <Database className="h-5 w-5 text-yellow-600 mr-3" />}
                {!feature.name.includes('Scanner') && !feature.name.includes('AI') && !feature.name.includes('Database') && !feature.name.includes('Cache') && 
                  <Settings className="h-5 w-5 text-gray-600 mr-3" />}
                <div>
                  <div className="text-sm font-medium text-gray-900">{feature.name}</div>
                  <div className="text-sm text-gray-500">{feature.description}</div>
                </div>
              </div>
              <div className="flex items-center">
                {feature.status === 'working' && <CheckCircle className="h-5 w-5 text-green-500" />}
                {feature.status === 'not_configured' && <AlertCircle className="h-5 w-5 text-gray-400" />}
                {feature.status === 'error' && <XCircle className="h-5 w-5 text-red-500" />}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Modals */}
      {showNetworkModal && (
        <AddNetworkModal
          onClose={() => setShowNetworkModal(false)}
          onSubmit={handleAddNetwork}
        />
      )}

      {showDomainModal && (
        <AddDomainModal
          onClose={() => setShowDomainModal(false)}
          onSubmit={handleAddDomain}
        />
      )}

      {showAIModal && (
        <ConfigureAIModal
          onClose={() => setShowAIModal(false)}
          onSubmit={handleAIConfig}
          aiConfig={aiConfig}
        />
      )}
    </div>
  );
};

// Add Network Modal
const AddNetworkModal = ({ onClose, onSubmit }) => {
  const [formData, setFormData] = useState({
    network: '',
    description: ''
  });

  const handleChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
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
              <h3 className="text-lg leading-6 font-medium text-gray-900 mb-4">
                Add Allowed Network
              </h3>
              
              <div className="space-y-4">
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">
                    Network (CIDR notation)
                  </label>
                  <input
                    type="text"
                    name="network"
                    value={formData.network}
                    onChange={handleChange}
                    className="input"
                    placeholder="e.g., 192.168.1.0/24"
                    required
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">
                    Description (Optional)
                  </label>
                  <input
                    type="text"
                    name="description"
                    value={formData.description}
                    onChange={handleChange}
                    className="input"
                    placeholder="Network description"
                  />
                </div>
              </div>
            </div>
            
            <div className="bg-gray-50 px-4 py-3 sm:px-6 sm:flex sm:flex-row-reverse">
              <button
                type="submit"
                className="btn btn-primary w-full sm:w-auto sm:ml-3"
              >
                Add Network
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

// Add Domain Modal
const AddDomainModal = ({ onClose, onSubmit }) => {
  const [formData, setFormData] = useState({
    domain: '',
    description: ''
  });

  const handleChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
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
              <h3 className="text-lg leading-6 font-medium text-gray-900 mb-4">
                Add Allowed Domain
              </h3>
              
              <div className="space-y-4">
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">
                    Domain
                  </label>
                  <input
                    type="text"
                    name="domain"
                    value={formData.domain}
                    onChange={handleChange}
                    className="input"
                    placeholder="e.g., example.com"
                    required
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">
                    Description (Optional)
                  </label>
                  <input
                    type="text"
                    name="description"
                    value={formData.description}
                    onChange={handleChange}
                    className="input"
                    placeholder="Domain description"
                  />
                </div>
              </div>
            </div>
            
            <div className="bg-gray-50 px-4 py-3 sm:px-6 sm:flex sm:flex-row-reverse">
              <button
                type="submit"
                className="btn btn-primary w-full sm:w-auto sm:ml-3"
              >
                Add Domain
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

// Configure AI Modal
const ConfigureAIModal = ({ onClose, onSubmit, aiConfig }) => {
  const [formData, setFormData] = useState({
    openai_api_key: aiConfig?.openai_api_key || '',
    anthropic_api_key: aiConfig?.anthropic_api_key || ''
  });

  const handleChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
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
              <h3 className="text-lg leading-6 font-medium text-gray-900 mb-4">
                Configure AI Integration
              </h3>
              
              <div className="space-y-4">
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">
                    OpenAI API Key
                  </label>
                  <input
                    type="password"
                    name="openai_api_key"
                    value={formData.openai_api_key}
                    onChange={handleChange}
                    className="input"
                    placeholder="sk-..."
                  />
                  <p className="text-xs text-gray-500 mt-1">
                    Get your API key from <a href="https://platform.openai.com/api-keys" target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:text-blue-800">OpenAI Platform</a>
                  </p>
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">
                    Anthropic API Key
                  </label>
                  <input
                    type="password"
                    name="anthropic_api_key"
                    value={formData.anthropic_api_key}
                    onChange={handleChange}
                    className="input"
                    placeholder="sk-ant-..."
                  />
                  <p className="text-xs text-gray-500 mt-1">
                    Get your API key from <a href="https://console.anthropic.com/" target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:text-blue-800">Anthropic Console</a>
                  </p>
                </div>
                
                <div className="bg-blue-50 p-3 rounded-lg">
                  <p className="text-sm text-blue-800">
                    <strong>Note:</strong> At least one AI service must be configured for AI-powered analysis to work. 
                    You can configure both OpenAI and Anthropic for redundancy.
                  </p>
                </div>
              </div>
            </div>
            
            <div className="bg-gray-50 px-4 py-3 sm:px-6 sm:flex sm:flex-row-reverse">
              <button
                type="submit"
                className="btn btn-primary w-full sm:w-auto sm:ml-3"
              >
                Save Configuration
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

export default Configuration;
