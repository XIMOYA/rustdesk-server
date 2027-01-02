<!-- admin-ui/src/views/ConnLogsPane.vue：显示近期连接请求及访问控制结果。 -->
<script setup>
import { ref, computed, h, onMounted } from 'vue'
import { createDiscreteApi, NTag } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const logs = ref([])

const CONN_TYPES = {
  '0': '远程桌面',
  '1': '文件传输',
  '2': '端口转发',
  '3': 'RDP',
  '4': '摄像头',
  '5': '终端',
}
const RESULTS = {
  ok: { text: '已请求', type: 'info' },
  requested: { text: '已请求', type: 'info' },
  denied: { text: '已拒绝', type: 'error' },
  offline: { text: '设备离线', type: 'warning' },
  id_not_exist: { text: 'ID 不存在', type: 'error' },
  auth_failed: { text: '密钥不匹配', type: 'error' },
}

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    logs.value = (await api.connLogs()).logs
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

const columns = computed(() => [
  { title: '时间', key: 'ts', width: 170 },
  { title: '来源 IP', key: 'from_ip', width: 150 },
  { title: '目标设备', key: 'target_id', width: 130 },
  {
    title: '类型',
    key: 'conn_type',
    width: 110,
    render: (row) => CONN_TYPES[row.conn_type] || row.conn_type || '—',
  },
  {
    title: '结果',
    key: 'result',
    render(row) {
      const r = RESULTS[row.result] || { text: row.result, type: 'default' }
      return h(NTag, { size: 'small', type: r.type }, { default: () => r.text })
    },
  },
])

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" style="margin-bottom: 14px">
      <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
      <n-text depth="3" style="font-size: 12px">
        来自 PunchHoleRequest 的实时埋点，记录谁在什么时候尝试连接哪台设备（最近 200 条）
      </n-text>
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
