<script setup>
import { ref, computed, h, onMounted } from 'vue'
import { createDiscreteApi, NButton, NPopconfirm, NSpace } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const keys = ref([])
const newNote = ref('')
const creating = ref(false)

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    keys.value = (await api.apiKeys()).keys
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function create() {
  creating.value = true
  try {
    const r = await api.createApiKey(newNote.value.trim())
    newNote.value = ''
    message.success('已创建，Key: ' + r.key)
    await refresh()
  } catch (e) {
    message.error(e.message || '创建失败')
  } finally {
    creating.value = false
  }
}

async function doDelete(row) {
  try {
    await api.deleteApiKey(row.key)
    message.success('已删除')
    await refresh()
  } catch (e) {
    message.error(e.message || '删除失败')
  }
}

const columns = computed(() => [
  { title: 'Key', key: 'key', ellipsis: { tooltip: true } },
  { title: '备注', key: 'note', width: 200, render: (r) => r.note || '—' },
  { title: '创建时间', key: 'created_at', width: 170 },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(NPopconfirm, { onPositiveClick: () => doDelete(row) }, {
        trigger: () => h(NButton, { size: 'small', quaternary: true, type: 'error' }, { default: () => '删除' }),
        default: () => '确定删除这个 API Key？',
      }),
  },
])

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" :size="10" style="margin-bottom: 14px">
      <n-input v-model:value="newNote" size="small" placeholder="备注（用途）" style="width: 220px" />
      <n-button size="small" type="primary" :loading="creating" @click="create">新建 API Key</n-button>
      <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
      <n-text depth="3" style="font-size: 12px">
        API Key 可直接用于管理台接口的 Authorization: Bearer 认证（脚本用）
      </n-text>
    </n-space>

    <n-data-table
      :columns="columns"
      :data="keys"
      :loading="loading"
      :row-key="(row) => row.key"
      :bordered="false"
      size="small"
    />
  </div>
</template>
