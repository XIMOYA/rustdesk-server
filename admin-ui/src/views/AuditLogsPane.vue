<script setup>
import { ref, computed, onMounted } from 'vue'
import { createDiscreteApi } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const logs = ref([])

const ACTIONS = {
  login: '登录',
  'peer.note': '改备注',
  'peer.delete': '删除设备',
  'peer.group': '设置分组',
  'peer.batch_delete': '批量删除',
  'peer.batch_note': '批量备注',
  'peer.batch_group': '批量分组',
  'group.create': '新建分组',
  'group.rename': '重命名分组',
  'group.delete': '删除分组',
}

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    logs.value = (await api.auditLogs()).logs
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

const columns = computed(() => [
  { title: '时间', key: 'ts', width: 170 },
  { title: '操作', key: 'action', width: 160, render: (row) => ACTIONS[row.action] || row.action },
  { title: '详情', key: 'detail' },
])

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" style="margin-bottom: 14px">
      <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
      <n-text depth="3" style="font-size: 12px">管理台自己的操作记录（最近 200 条）</n-text>
    </n-space>
    <n-data-table
      :columns="columns"
      :data="logs"
      :loading="loading"
      :row-key="(row) => row.id"
      :bordered="false"
      size="small"
      :max-height="560"
    />
  </div>
</template>
