<script setup>
import { ref, onMounted } from 'vue'
import { createDiscreteApi } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const enabled = ref(false)
const secret = ref('')
const otpauth = ref('')
const code = ref('')
const busy = ref(false)

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    const r = await api.twofa()
    enabled.value = !!r.enabled
    secret.value = r.secret || ''
    otpauth.value = r.otpauth || ''
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function setup() {
  busy.value = true
  try {
    const r = await api.twofaSetup()
    secret.value = r.secret
    otpauth.value = r.otpauth
    message.success('已生成密钥，请用验证器扫码/手动添加后输入 6 位码确认')
  } catch (e) {
    message.error(e.message || '生成失败')
  } finally {
    busy.value = false
  }
}

async function enable() {
  if (!code.value) return
  busy.value = true
  try {
    await api.twofaEnable(code.value.trim())
    enabled.value = true
    secret.value = ''
    otpauth.value = ''
    code.value = ''
    message.success('两步验证已启用')
  } catch (e) {
    message.error(e.message || '启用失败')
  } finally {
    busy.value = false
  }
}

async function disable() {
  if (!code.value) {
    message.warning('请输入当前验证码')
    return
  }
  busy.value = true
  try {
    await api.twofaDisable(code.value.trim())
    enabled.value = false
    code.value = ''
    message.success('两步验证已关闭')
  } catch (e) {
    message.error(e.message || '关闭失败')
  } finally {
    busy.value = false
  }
}

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" :size="10" style="margin-bottom: 14px">
      <n-tag :type="enabled ? 'success' : 'default'" size="small">
        {{ enabled ? '两步验证已启用' : '两步验证未启用' }}
      </n-tag>
      <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
    </n-space>

    <n-card v-if="!enabled" :bordered="false" style="max-width: 560px; background: #18181c">
      <n-space vertical :size="12">
        <n-text depth="3" style="font-size: 13px">
          用手机验证器（Google Authenticator / Microsoft Authenticator / 1Password 等）添加下面的密钥，
          登录管理台时输入 6 位验证码。
        </n-text>
        <n-button size="small" type="primary" :loading="busy" @click="setup">生成密钥</n-button>
        <template v-if="secret">
          <n-card :bordered="false" style="background: #101014">
            <div style="font-size: 12px; color: #888">密钥（Base32）</div>
            <div style="font-family: Consolas, monospace; font-size: 16px; letter-spacing: 1px; word-break: break-all">
              {{ secret }}
            </div>
            <div style="font-size: 12px; color: #888; margin-top: 10px">otpauth 链接</div>
            <div style="font-family: Consolas, monospace; font-size: 12px; word-break: break-all">
              {{ otpauth }}
            </div>
          </n-card>
          <n-input v-model:value="code" placeholder="输入验证器里的 6 位验证码确认" :maxlength="6" />
          <n-button size="small" type="primary" :loading="busy" @click="enable">确认启用</n-button>
        </template>
      </n-space>
    </n-card>

    <n-card v-else :bordered="false" style="max-width: 560px; background: #18181c">
      <n-space vertical :size="12">
        <n-text depth="3" style="font-size: 13px">要关闭两步验证，请输入当前验证码。</n-text>
        <n-input v-model:value="code" placeholder="当前 6 位验证码" :maxlength="6" />
        <n-button size="small" type="error" ghost :loading="busy" @click="disable">关闭两步验证</n-button>
      </n-space>
    </n-card>
  </div>
</template>
