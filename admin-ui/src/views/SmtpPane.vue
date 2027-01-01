<script setup>
import { ref, onMounted } from 'vue'
import { createDiscreteApi } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const saving = ref(false)
const hasPass = ref(false)
const form = ref({ host: '', port: '', user: '', password: '', from: '' })
const testTo = ref('')
const testing = ref(false)

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    const r = await api.smtp()
    form.value.host = r.host || ''
    form.value.port = r.port || ''
    form.value.user = r.user || ''
    form.value.from = r.from || ''
    hasPass.value = !!r.has_pass
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function save() {
  saving.value = true
  try {
    await api.setSmtp(form.value)
    message.success('已保存')
    form.value.password = ''
    await refresh()
  } catch (e) {
    message.error(e.message || '保存失败')
  } finally {
    saving.value = false
  }
}

async function sendTest() {
  if (!testTo.value.trim()) {
    message.warning('请输入收件人邮箱')
    return
  }
  testing.value = true
  try {
    await api.testSmtp(testTo.value.trim())
    message.success('测试邮件已发送（看收件箱）')
  } catch (e) {
    message.error(e.message || '发送失败')
  } finally {
    testing.value = false
  }
}

onMounted(() => refresh(false))
</script>

<template>
  <div style="max-width: 620px">
    <n-space vertical :size="12">
      <n-text depth="3" style="font-size: 12px">
        SMTP 用于给用户发通知/邀请邮件。目前只支持明文 SMTP（25 端口或内网中继），STARTTLS 未支持。
      </n-text>
      <n-input v-model:value="form.host" placeholder="SMTP 主机，如 smtp.example.com" />
      <n-input v-model:value="form.port" placeholder="端口，如 25 或 587" />
      <n-input v-model:value="form.user" placeholder="登录用户名（不需要认证可留空）" />
      <n-input
        v-model:value="form.password"
        type="password"
        :placeholder="hasPass ? '密码已保存（不填则不改）' : 'SMTP 密码'"
      />
      <n-input v-model:value="form.from" placeholder="发件人，如 noreply@example.com" />
      <n-space>
        <n-button size="small" type="primary" :loading="saving" @click="save">保存</n-button>
        <n-button size="small" :loading="loading" @click="refresh(false)">重新读取</n-button>
      </n-space>

      <n-divider style="margin: 8px 0" />

      <n-space align="center" :size="10">
        <n-input v-model:value="testTo" placeholder="收件人邮箱（测试发送）" style="width: 260px" />
        <n-button size="small" :loading="testing" @click="sendTest">发送测试邮件</n-button>
      </n-space>
    </n-space>
  </div>
</template>
