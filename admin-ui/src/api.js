// admin-ui/src/api.js
// 后端 /api/* 的薄封装；token 存 localStorage
const TOKEN_KEY = 'rustdesk_admin_token'

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || ''
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token)
  else localStorage.removeItem(TOKEN_KEY)
}

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) }
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  const token = getToken()
  if (token) headers['Authorization'] = `Bearer ${token}`
  const res = await fetch(path, { ...options, headers })
  let data = null
  try {
    data = await res.json()
  } catch (e) {
    // 非 JSON 响应
  }
  if (res.status === 401) {
    setToken('')
    const err = new Error((data && data.error) || '未登录或登录已过期')
    err.unauthorized = true
    err.data = data
    throw err
  }
  if (!res.ok) {
    throw new Error((data && data.error) || `请求失败 (${res.status})`)
  }
  return data
}

export const api = {
  login: (password, otp) =>
    request('/api/login', {
      method: 'POST',
      body: JSON.stringify(otp ? { password, otp } : { password }),
    }),
  peers: () => request('/api/peers'),
  setNote: (id, note) =>
    request(`/api/peers/${encodeURIComponent(id)}/note`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  deletePeer: (id) =>
    request(`/api/peers/${encodeURIComponent(id)}/delete`, { method: 'POST' }),
  setPeerGroup: (id, group) =>
    request(`/api/peers/${encodeURIComponent(id)}/group`, {
      method: 'POST',
      body: JSON.stringify({ group }),
    }),
  groups: () => request('/api/groups'),
  createGroup: (name) =>
    request('/api/groups', { method: 'POST', body: JSON.stringify({ name }) }),
  renameGroup: (guid, name) =>
    request(`/api/groups/${guid}/rename`, {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  deleteGroup: (guid) =>
    request(`/api/groups/${guid}/delete`, { method: 'POST' }),
  batch: (action, ids, value = '') =>
    request('/api/batch', {
      method: 'POST',
      body: JSON.stringify({ action, ids, value }),
    }),
  connLogs: () => request('/api/conn-logs'),
  auditLogs: () => request('/api/audit-logs'),
  users: () => request('/api/users'),
  createUser: (payload) =>
    request('/api/users', { method: 'POST', body: JSON.stringify(payload) }),
  setUserPassword: (guid, password) =>
    request(`/api/users/${guid}/password`, {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
  setUserStatus: (guid, status) =>
    request(`/api/users/${guid}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  deleteUser: (guid) => request(`/api/users/${guid}/delete`, { method: 'POST' }),
  strategy: () => request('/api/strategy'),
  setStrategy: (config_options) =>
    request('/api/strategy', {
      method: 'POST',
      body: JSON.stringify({ config_options }),
    }),
  apiKeys: () => request('/api/api-keys'),
  createApiKey: (note) =>
    request('/api/api-keys', { method: 'POST', body: JSON.stringify({ note }) }),
  deleteApiKey: (key) =>
    request('/api/api-keys/delete', { method: 'POST', body: JSON.stringify({ key }) }),
  userGroups: () => request('/api/user-groups'),
  createUserGroup: (name) =>
    request('/api/user-groups', { method: 'POST', body: JSON.stringify({ name }) }),
  renameUserGroup: (guid, name) =>
    request(`/api/user-groups/${guid}/rename`, {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  deleteUserGroup: (guid) =>
    request(`/api/user-groups/${guid}/delete`, { method: 'POST' }),
  setUserGroupPermissions: (guid, users, groups) =>
    request(`/api/user-groups/${guid}/permissions`, {
      method: 'POST',
      body: JSON.stringify({ users, groups }),
    }),
  setUserGroupMembers: (guid, users) =>
    request(`/api/user-groups/${guid}/members`, {
      method: 'POST',
      body: JSON.stringify({ users }),
    }),
  setUserGroupAccess: (guid, groups) =>
    request(`/api/user-groups/${guid}/access`, {
      method: 'POST',
      body: JSON.stringify({ groups }),
    }),
  settings: () => request('/api/settings'),
  setSettings: (s) => request('/api/settings', { method: 'POST', body: JSON.stringify(s) }),
  twofa: () => request('/api/2fa'),
  twofaSetup: () => request('/api/2fa/setup', { method: 'POST' }),
  twofaEnable: (code) =>
    request('/api/2fa/enable', { method: 'POST', body: JSON.stringify({ code }) }),
  twofaDisable: (code) =>
    request('/api/2fa/disable', { method: 'POST', body: JSON.stringify({ code }) }),
  smtp: () => request('/api/smtp'),
  setSmtp: (v) => request('/api/smtp', { method: 'POST', body: JSON.stringify(v) }),
  testSmtp: (to) => request('/api/smtp/test', { method: 'POST', body: JSON.stringify({ to }) }),
}
