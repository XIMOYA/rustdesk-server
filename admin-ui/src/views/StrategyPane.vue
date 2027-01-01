<script setup>
import { ref, onMounted } from 'vue'
import { createDiscreteApi } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const saving = ref(false)
const text = ref('{}')
const updatedAt = ref(0)

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    const r = await api.strategy()
    text.value = JSON.stringify(r.config_options || {}, null, 2)
    updatedAt.value = r.updated_at || 0
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function save() {
  let obj
  try {
    obj = JSON.parse(text.value)
    if (typeof obj !== 'object' || Array.isArray(obj) || obj === null) throw new Error('必须是 JSON 对象')
  } catch (e) {
    message.error('JSON 格式不对：' + e.message)
    return
  }
  saving.value = true
  try {
    const r = await api.setStrategy(obj)
    updatedAt.value = r.updated_at || 0
    message.success('策略已保存，客户端下次心跳会收到更新')
  } catch (e) {
    message.error(e.message || '保存失败')
  } finally {
    saving.value = false
  }
}

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" :size="10" style="margin-bottom: 10px">
      <n-button size="small" type="primary" :loading="saving" @click="save">保存策略</n-button>
      <n-button size="small" :loading="loading" @click="refresh(false)">重新读取</n-button>
      <n-text depth="3" style="font-size: 12px">
        下发到客户端「设置」的 config_options（键值对 JSON）；客户端心跳时会自动拉取
      </n-text>
    </n-space>

    <n-input
      v-model:value="text"
      type="textarea"
      :autosize="{ minRows: 12, maxRows: 26 }"
      placeholder='例如：{"enable-file-transfer": "N", "approve-mode": "password"}'
      style="font-family: Consolas, Monaco, monospace; font-size: 13px"
    />

    <n-space vertical :size="6" style="margin-top: 12px">
      <n-text depth="3" style="font-size: 12px">常见 config_options 键（客户端 rustdesk 通用设置）：</n-text>
      <n-text depth="3" style="font-size: 12px">
        enable-audio · enable-clipboard · enable-file-transfer · enable-tunnel · enable-remote-restart ·
        enable-record-session · enable-block-input · approve-mode · allow-remote-config-modification ·
        enable-privacy-mode · enable-camera · enable-terminal
      </n-text>
      <n-text depth="3" style="font-size: 12px">值一般是 "Y"/"N" 或具体字符串；填错不会破坏客户端，只是不生效。</n-text>
    </n-space>
  </div>
</template>
