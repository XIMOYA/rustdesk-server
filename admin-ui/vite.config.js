import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 管理台前端: 构建产物给 hbbs 的 --web-dir 托管
export default defineConfig({
  plugins: [vue()],
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:21114',
    },
  },
})
