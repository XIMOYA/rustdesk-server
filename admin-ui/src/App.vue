<script setup>
import { ref } from 'vue'
import { darkTheme, createDiscreteApi } from 'naive-ui'
import { getToken, setToken } from './api'
import LoginView from './views/LoginView.vue'
import DashboardView from './views/DashboardView.vue'

const { message } = createDiscreteApi(['message'])

const token = ref(getToken())

function onLoggedIn(t) {
  setToken(t)
  token.value = t
}
function onLogout() {
  setToken('')
  token.value = ''
  message.success('已退出登录')
}
</script>

<template>
  <n-config-provider :theme="darkTheme">
    <div class="page">
      <login-view v-if="!token" @logged-in="onLoggedIn" />
      <dashboard-view v-else @logout="onLogout" />
    </div>
  </n-config-provider>
</template>

<style>
html,
body,
#app {
  height: 100%;
  margin: 0;
}
body {
  background: #101014;
  color: #e5e5e5;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC',
    'Microsoft YaHei', sans-serif;
}
.page {
  min-height: 100vh;
  box-sizing: border-box;
}
</style>
