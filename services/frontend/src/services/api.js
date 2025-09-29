import axios from 'axios';

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

// Create axios instance
const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor to add auth token
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor to handle auth errors
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      // Token expired or invalid
      localStorage.removeItem('token');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

// Auth Service
export const authService = {
  setToken: (token) => {
    if (token) {
      api.defaults.headers.common['Authorization'] = `Bearer ${token}`;
    } else {
      delete api.defaults.headers.common['Authorization'];
    }
  },

  login: async (username, password) => {
    const response = await api.post('/api/auth/login', {
      username,
      password,
    });
    return response.data;
  },

  getCurrentUser: async () => {
    const response = await api.get('/api/auth/me');
    return response.data;
  },

  logout: async () => {
    const response = await api.post('/api/auth/logout');
    return response.data;
  },
};

// Scans Service
export const scansService = {
  getScans: async (params = {}) => {
    const response = await api.get('/api/scans/', { params });
    return response.data;
  },

  getScan: async (scanId) => {
    const response = await api.get(`/api/scans/${scanId}`);
    return response.data;
  },

  getDetailedScan: async (scanId) => {
    const response = await api.get(`/api/scans/${scanId}/detailed`);
    return response.data;
  },

  createScan: async (scanData) => {
    const response = await api.post('/api/scans/', scanData);
    return response.data;
  },

  deleteScan: async (scanId) => {
    const response = await api.delete(`/api/scans/${scanId}`);
    return response.data;
  },

  stopScan: async (scanId) => {
    const response = await api.post(`/api/scans/${scanId}/stop`);
    return response.data;
  },

  getAIAnalysis: async (scanId) => {
    const response = await api.get(`/api/scans/${scanId}/ai-analysis`);
    return response.data;
  },
};

// Vulnerabilities Service
export const vulnerabilitiesService = {
  getVulnerabilities: async (params = {}) => {
    const response = await api.get('/api/vulnerabilities/', { params });
    return response.data;
  },

  getVulnerability: async (vulnerabilityId) => {
    const response = await api.get(`/api/vulnerabilities/${vulnerabilityId}`);
    return response.data;
  },

  updateVulnerability: async (vulnerabilityId, updateData) => {
    const response = await api.patch(`/api/vulnerabilities/${vulnerabilityId}`, updateData);
    return response.data;
  },

  getVulnerabilityStats: async () => {
    const response = await api.get('/api/vulnerabilities/stats/summary');
    return response.data;
  },
};

// Reports Service
export const reportsService = {
  getReports: async (params = {}) => {
    const response = await api.get('/api/reports/', { params });
    return response.data;
  },

  getReport: async (reportId) => {
    const response = await api.get(`/api/reports/${reportId}`);
    return response.data;
  },

  createReport: async (reportData) => {
    const response = await api.post('/api/reports/', reportData);
    return response.data;
  },

  downloadReport: async (reportId) => {
    const response = await api.get(`/api/reports/${reportId}/download`, {
      responseType: 'blob',
    });
    return response.data;
  },

  deleteReport: async (reportId) => {
    const response = await api.delete(`/api/reports/${reportId}`);
    return response.data;
  },
};


// Dashboard Service
export const dashboardService = {
  getStats: async () => {
    const response = await api.get('/api/dashboard/stats');
    return response.data;
  },

  getTrends: async (days = 30) => {
    const response = await api.get('/api/dashboard/trends', { params: { days } });
    return response.data;
  },

  getTopVulnerabilities: async (limit = 10) => {
    const response = await api.get('/api/dashboard/top-vulnerabilities', { params: { limit } });
    return response.data;
  },

  getRecentActivity: async (limit = 20) => {
    const response = await api.get('/api/dashboard/recent-activity', { params: { limit } });
    return response.data;
  },

  getRiskDistribution: async () => {
    const response = await api.get('/api/dashboard/risk-distribution');
    return response.data;
  },
};

// Configuration Service
export const configService = {
  getAllowedNetworks: async () => {
    const response = await api.get('/api/config/allowed-networks');
    return response.data;
  },

  createAllowedNetwork: async (networkData) => {
    const response = await api.post('/api/config/allowed-networks', networkData);
    return response.data;
  },

  deleteAllowedNetwork: async (networkId) => {
    const response = await api.delete(`/api/config/allowed-networks/${networkId}`);
    return response.data;
  },

  getAllowedDomains: async () => {
    const response = await api.get('/api/config/allowed-domains');
    return response.data;
  },

  createAllowedDomain: async (domainData) => {
    const response = await api.post('/api/config/allowed-domains', domainData);
    return response.data;
  },

  deleteAllowedDomain: async (domainId) => {
    const response = await api.delete(`/api/config/allowed-domains/${domainId}`);
    return response.data;
  },

  getSystemInfo: async () => {
    const response = await api.get('/api/config/system-info');
    return response.data;
  },

  getFeatures: async () => {
    const response = await api.get('/api/config/features');
    return response.data;
  },

  getAIConfig: async () => {
    const response = await api.get('/api/config/ai-config');
    return response.data;
  },

  updateAIConfig: async (config) => {
    const response = await api.post('/api/config/ai-config', config);
    return response.data;
  },
};

export default api;
