<script setup>
import { ref } from 'vue'
import { createDiscreteApi } from 'naive-ui'
import { api } from '../api'

const emit = defineEmits(['logged-in'])
const { message } = createDiscreteApi(['message'])

const password = ref('')
const loading = ref(false)

async function submit() {
  if (!password.value) return
  loading.value = true
  try {
    const res = await api.login(password.value)
    emit('logged-in', res.token)
  } catch (e) {
    message.error(e.message || '登录失败')
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-wrap">
    <n-card class="login-card" :bordered="false">
      <template #header>
        <span style="font-weight: 600">RustDesk 管理台</span>
      </template>
      <n-space vertical :size="16">
        <n-text depth="3" style="font-size: 13px">请输入管理密码</n-text>
        <n-input
          v-model:value="password"
          type="password"
          show-password-on="click"
          size="large"
          placeholder="管理密码"
          @keyup.enter="submit"
        />
        <n-button type="primary" size="large" block :loading="loading" @click="submit">
          登录
        </n-button>
      </n-space>
    </n-card>
  </div>
</template>

<style scoped>
.login-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
}
.login-card {
  width: 360px;
  box-shadow: 0 8px 32px rgba(0, 0, 0, 0.35);
}
</style>
