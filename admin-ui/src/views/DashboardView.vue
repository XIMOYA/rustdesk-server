<script setup>
import { ref, computed, h, onMounted, onUnmounted } from 'vue'
import { createDiscreteApi, NTag, NButton, NPopconfirm, NSpace } from 'naive-ui'
import { api } from '../api'

const emit = defineEmits(['logout'])
const { message } = createDiscreteApi(['message'])

const loading = ref(false)
const data = ref({ peers: [], online: 0, total: 0, version: '', uptime_secs: 0 })
const keyword = ref('')
const autoRefresh = ref(true)
let timer = null

const editVisible = ref(false)
const editId = ref('')
const editNote = ref('')
const saving = ref(false)

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    data.value = await api.peers()
  } catch (e) {
    if (e.unauthorized) {
      emit('logout')
      return
    }
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

const rows = computed(() => {
  const k = keyword.value.trim().toLowerCase()
  if (!k) return data.value.peers
  return data.value.peers.filter(
    (p) =>
      (p.id || '').toLowerCase().includes(k) ||
      (p.note || '').toLowerCase().includes(k) ||
      (p.ip || '').toLowerCase().includes(k)
  )
})

function openEdit(row) {
  editId.value = row.id
  editNote.value = row.note || ''
  editVisible.value = true
}

async function saveNote() {
  saving.value = true
  try {
    await api.setNote(editId.value, editNote.value.trim())
    editVisible.value = false
    message.success('备注已保存')
    await refresh()
  } catch (e) {
    message.error(e.message || '保存失败')
  } finally {
    saving.value = false
  }
}

async function doDelete(row) {
  try {
    await api.deletePeer(row.id)
    message.success(`已删除 ${row.id}`)
    await refresh()
  } catch (e) {
    message.error(e.message || '删除失败')
  }
}

const columns = computed(() => [
  { title: 'ID', key: 'id', width: 150 },
  {
    title: '状态',
    key: 'online',
    width: 90,
    render(row) {
      return h(
        NTag,
        { type: row.online ? 'success' : 'default', size: 'small', round: true },
        { default: () => (row.online ? '在线' : '离线') }
      )
    },
  },
  {
    title: 'IP',
    key: 'ip',
    width: 160,
    render: (row) => row.ip || '—',
  },
  {
    title: '最近上报',
    key: 'last_seen_secs',
    width: 110,
    render: (row) => (row.last_seen_secs == null ? '—' : `${row.last_seen_secs}s 前`),
  },
  {
    title: '备注',
    key: 'note',
    ellipsis: { tooltip: true },
    render: (row) => row.note || '—',
  },
  {
    title: '创建时间',
    key: 'created_at',
    width: 170,
  },
  {
    title: '操作',
    key: 'actions',
    width: 150,
    render(row) {
      return h(NSpace, { size: 'small' }, () => [
        h(
          NButton,
          { size: 'small', quaternary: true, type: 'primary', onClick: () => openEdit(row) },
          { default: () => '备注' }
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => doDelete(row) },
          {
            trigger: () =>
              h(
                NButton,
                { size: 'small', quaternary: true, type: 'error' },
                { default: () => '删除' }
              ),
            default: () => `确定删除设备 ${row.id} 的记录？`,
          }
        ),
      ])
    },
  },
])

function fmtUptime(secs) {
  const s = secs || 0
  const d = Math.floor(s / 86400)
  const hh = Math.floor((s % 86400) / 3600)
  const mm = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d} 天 ${hh} 小时`
  if (hh > 0) return `${hh} 小时 ${mm} 分`
  return `${mm} 分钟`
}

function toggleAuto(val) {
  autoRefresh.value = val
  if (val) timer = setInterval(() => refresh(true), 5000)
  else if (timer) {
    clearInterval(timer)
    timer = null
  }
}

onMounted(() => {
  refresh(false)
  timer = setInterval(() => refresh(true), 5000)
})
onUnmounted(() => {
  if (timer) clearInterval(timer)
})
</script>

<template>
  <div class="dash">
    <div class="dash-header">
      <n-space align="center" :size="16">
        <span class="title">RustDesk 管理台</span>
        <n-tag size="small" :bordered="false">v{{ data.version }}</n-tag>
        <n-text depth="3" style="font-size: 12px">已运行 {{ fmtUptime(data.uptime_secs) }}</n-text>
      </n-space>
      <n-space align="center" :size="12">
        <n-switch :value="autoRefresh" @update:value="toggleAuto" size="small" />
        <n-text depth="3" style="font-size: 12px">自动刷新</n-text>
        <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
        <n-button size="small" quaternary @click="emit('logout')">退出</n-button>
      </n-space>
    </div>

    <n-space :size="16" class="dash-stats">
      <n-card :bordered="false" class="stat-card">
        <n-statistic label="在线设备">
          <span style="color: #63e2b7">{{ data.online }}</span>
        </n-statistic>
      </n-card>
      <n-card :bordered="false" class="stat-card">
        <n-statistic label="设备总数">{{ data.total }}</n-statistic>
      </n-card>
      <n-card :bordered="false" class="stat-card">
        <n-statistic label="离线设备">{{ data.total - data.online }}</n-statistic>
      </n-card>
    </n-space>

    <n-card :bordered="false" class="dash-table">
      <template #header>
        <n-input
          v-model:value="keyword"
          size="small"
          placeholder="搜索 ID / 备注 / IP"
          clearable
          style="width: 260px"
        />
      </template>
      <n-data-table
        :columns="columns"
        :data="rows"
        :loading="loading"
        :row-key="(row) => row.id"
        :bordered="false"
        size="small"
        :max-height="560"
      />
    </n-card>

    <n-modal
      v-model:show="editVisible"
      preset="dialog"
      title="编辑备注"
      positive-text="保存"
      negative-text="取消"
      :loading="saving"
      @positive-click="saveNote"
    >
      <n-input
        v-model:value="editNote"
        placeholder="给这个设备起个名字，比如：家里的电脑"
        maxlength="300"
        show-count
        @keyup.enter="saveNote"
      />
    </n-modal>
  </div>
</template>

<style scoped>
.dash {
  max-width: 1100px;
  margin: 0 auto;
  padding: 24px 20px 40px;
}
.dash-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
  flex-wrap: wrap;
  gap: 10px;
}
.title {
  font-size: 18px;
  font-weight: 600;
}
.dash-stats {
  margin-bottom: 16px;
}
.stat-card {
  flex: 1;
  min-width: 160px;
  background: #18181c;
}
.dash-table {
  background: #18181c;
}
</style>
