<script setup>
import { ref } from 'vue'
import { createDiscreteApi } from 'naive-ui'
import { api } from '../api'

const emit = defineEmits(['logged-in'])
const { message } = createDiscreteApi(['message'])

const password = ref('')
const otp = ref('')
const need2fa = ref(false)
const loading = ref(false)

async function submit() {
  if (!password.value) return
  if (need2fa.value && !otp.value) {
    message.warning('请输入两步验证码')
    return
  }
  loading.value = true
  try {
    const res = await api.login(password.value, need2fa.value ? otp.value.trim() : '')
    emit('logged-in', res.token)
  } catch (e) {
    if (e.data && e.data.need_2fa) {
      need2fa.value = true
      message.warning(e.message || '需要两步验证码')
    } else {
      message.error(e.message || '登录失败')
    }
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
        <template v-if="need2fa">
          <n-text depth="3" style="font-size: 13px">两步验证码（验证器 App 里的 6 位数字）</n-text>
          <n-input
            v-model:value="otp"
            size="large"
            placeholder="6 位验证码"
            :maxlength="6"
            @keyup.enter="submit"
          />
        </template>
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
