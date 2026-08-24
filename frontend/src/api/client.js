import axios from 'axios'

const api = axios.create({ baseURL: '', timeout: 15000 })

api.interceptors.response.use(
  r => r,
  err => {
    if (err.response?.status === 401) {
      localStorage.removeItem('ts_token')
      localStorage.removeItem('ts_user')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

export default api
