import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api/iptables': 'http://127.0.0.1:3002',
      '/api': 'http://127.0.0.1:3001',
    },
  },
})