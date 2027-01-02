<!-- admin-ui/src/views/DevicesPane.vue：设备列表、在线状态及单台和批量操作。 -->
<script setup>
import { ref, computed, h, onMounted, onUnmounted } from 'vue'
import { createDiscreteApi, NTag, NButton, NPopconfirm, NSpace } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])

const loading = ref(false)
const data = ref({ peers: [], online: 0, total: 0, version: '', uptime_secs: 0 })
const groups = ref([])
const keyword = ref('')
const autoRefresh = ref(true)
const checkedRows = ref([])
let timer = null

const detailShow = ref(false)
const detailRow = ref(null)

const editVisible = ref(false)
const editId = ref('')
const editNote = ref('')
const saving = ref(false)

const batchNoteVisible = ref(false)
const batchNote = ref('')

const groupModal = ref({ show: false, batch: false, id: '', value: null })

async function loadGroups() {
  try {
    groups.value = (await api.groups()).groups
  } catch (e) {
    /* ignore */
  }
}

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    data.value = await api.peers()
  } catch (e) {
    if (e.unauthorized) {
      window.location.reload()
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
      (p.ip || '').toLowerCase().includes(k) ||
      (p.group || '').toLowerCase().includes(k)
  )
})

const groupOptions = computed(() => groups.value.map((g) => ({ label: g.name, value: g.guid })))

function openDetail(row) {
  detailRow.value = row
  detailShow.value = true
}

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
    return false
  } finally {
    saving.value = false
  }
}

async function saveBatchNote() {
  saving.value = true
  try {
    await api.batch('note', checkedRows.value, batchNote.value.trim())
    batchNoteVisible.value = false
    batchNote.value = ''
    checkedRows.value = []
    message.success('批量备注已保存')
    await refresh()
  } catch (e) {
    message.error(e.message || '保存失败')
    return false
  } finally {
    saving.value = false
  }
}

function openGroup(row) {
  groupModal.value = { show: true, batch: false, id: row.id, value: row.group_guid || null }
}
function openBatchGroup() {
  groupModal.value = { show: true, batch: true, id: '', value: null }
}

async function saveGroupModal() {
  saving.value = true
  try {
    const g = groupModal.value
    if (g.batch) {
      await api.batch('group', checkedRows.value, g.value || '')
      checkedRows.value = []
    } else {
      await api.setPeerGroup(g.id, g.value || '')
    }
    groupModal.value.show = false
    message.success('分组已更新')
    await refresh()
  } catch (e) {
    message.error(e.message || '保存失败')
    return false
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

async function doBatchDelete() {
  try {
    const res = await api.batch('delete', checkedRows.value)
    message.success(`已删除 ${res.count ?? checkedRows.value.length} 台设备`)
    checkedRows.value = []
    await refresh()
  } catch (e) {
    message.error(e.message || '删除失败')
    return false
  }
}

const columns = computed(() => [
  { type: 'selection' },
  { title: 'ID', key: 'id', width: 140 },
  {
    title: '状态',
    key: 'online',
    width: 84,
    render(row) {
      return h(
        NTag,
        { type: row.online ? 'success' : 'default', size: 'small', round: true },
        { default: () => (row.online ? '在线' : '离线') }
      )
    },
  },
  { title: 'IP', key: 'ip', width: 140, render: (row) => row.ip || '—' },
  { title: '主机名', key: 'hostname', width: 130, render: (row) => row.hostname || '—' },
  { title: '系统', key: 'os', width: 110, render: (row) => row.os || '—' },
  {
    title: '最近上报',
    key: 'last_seen_secs',
    width: 100,
    render: (row) => (row.last_seen_secs == null ? '—' : `${row.last_seen_secs}s 前`),
  },
  { title: '分组', key: 'group', width: 120, render: (row) => row.group || '—' },
  { title: '备注', key: 'note', ellipsis: { tooltip: true }, render: (row) => row.note || '—' },
  { title: '创建时间', key: 'created_at', width: 160 },
  {
    title: '操作',
    key: 'actions',
    width: 260,
    render(row) {
      return h(NSpace, { size: 4 }, () => [
        h(
          NButton,
          { size: 'small', quaternary: true, onClick: () => openDetail(row) },
          { default: () => '详情' }
        ),
        h(
          NButton,
          { size: 'small', quaternary: true, type: 'primary', onClick: () => openEdit(row) },
          { default: () => '备注' }
        ),
        h(
          NButton,
          { size: 'small', quaternary: true, onClick: () => openGroup(row) },
          { default: () => '分组' }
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
  if (timer !== null) clearInterval(timer)
  timer = val ? setInterval(() => refresh(true), 5000) : null
}

onMounted(() => {
  toggleAuto(autoRefresh.value)
  refresh(false)
  loadGroups()
})
onUnmounted(() => toggleAuto(false))
</script>

<template>
  <div>
    <n-space :size="16" class="stats">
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
      <n-card :bordered="false" class="stat-card">
        <n-statistic label="服务端">{{ data.version }} · {{ fmtUptime(data.uptime_secs) }}</n-statistic>
      </n-card>
    </n-space>

    <n-card :bordered="false" class="table-card">
      <template #header>
        <n-space align="center" :size="10">
          <n-input
            v-model:value="keyword"
            size="small"
            placeholder="搜索 ID / 备注 / IP / 分组"
            clearable
            style="width: 240px"
          />
          <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
          <n-switch :value="autoRefresh" size="small" @update:value="toggleAuto" />
          <n-text depth="3" style="font-size: 12px">自动刷新</n-text>
        </n-space>
      </template>

      <div v-if="checkedRows.length" class="batch-bar">
        <span>已选 {{ checkedRows.length }} 台</span>
        <n-button size="small" @click="batchNoteVisible = true">批量备注</n-button>
        <n-button size="small" @click="openBatchGroup">批量分组</n-button>
        <n-popconfirm @positive-click="doBatchDelete">
          <template #trigger>
            <n-button size="small" type="error" ghost>批量删除</n-button>
          </template>
          确定删除选中的 {{ checkedRows.length }} 台设备记录？
        </n-popconfirm>
        <n-button size="small" quaternary @click="checkedRows = []">取消选择</n-button>
      </div>

      <n-data-table
        v-model:checked-row-keys="checkedRows"
        :columns="columns"
        :data="rows"
        :loading="loading"
        :row-key="(row) => row.id"
        :bordered="false"
        size="small"
        :max-height="540"
      />
    </n-card>

    <!-- 备注 -->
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

    <!-- 批量备注 -->
    <n-modal
      v-model:show="batchNoteVisible"
      preset="dialog"
      :title="`批量备注（${checkedRows.length} 台）`"
      positive-text="保存"
      negative-text="取消"
      :loading="saving"
      @positive-click="saveBatchNote"
    >
      <n-input v-model:value="batchNote" placeholder="留空 = 清除备注" maxlength="300" />
    </n-modal>

    <!-- 分组 -->
    <n-modal
      v-model:show="groupModal.show"
      preset="dialog"
      :title="groupModal.batch ? `批量分组（${checkedRows.length} 台）` : '设置分组'"
      positive-text="保存"
      negative-text="取消"
      :loading="saving"
      @positive-click="saveGroupModal"
    >
      <n-select
        v-model:value="groupModal.value"
        :options="groupOptions"
        placeholder="选择分组（清空 = 移出分组）"
        clearable
      />
    </n-modal>

    <!-- 详情抽屉 -->
    <n-drawer v-model:show="detailShow" :width="400">
      <n-drawer-content :title="detailRow ? `设备 ${detailRow.id}` : '设备详情'" closable>
        <n-descriptions v-if="detailRow" :column="1" bordered size="small" label-placement="left">
          <n-descriptions-item label="ID">{{ detailRow.id }}</n-descriptions-item>
          <n-descriptions-item label="状态">
            {{ detailRow.online ? '在线' : '离线' }}
          </n-descriptions-item>
          <n-descriptions-item label="IP">{{ detailRow.ip || '—' }}</n-descriptions-item>
          <n-descriptions-item label="主机名">{{ detailRow.hostname || '—' }}</n-descriptions-item>
          <n-descriptions-item label="系统">{{ detailRow.os || '—' }}</n-descriptions-item>
          <n-descriptions-item label="登录用户">{{ detailRow.username || '—' }}</n-descriptions-item>
          <n-descriptions-item label="客户端版本">{{ detailRow.version || '—' }}</n-descriptions-item>
          <n-descriptions-item label="连接地址">{{ detailRow.addr || '—' }}</n-descriptions-item>
          <n-descriptions-item label="最近上报">
            {{ detailRow.last_seen_secs == null ? '—' : detailRow.last_seen_secs + ' 秒前' }}
          </n-descriptions-item>
          <n-descriptions-item label="分组">{{ detailRow.group || '—' }}</n-descriptions-item>
          <n-descriptions-item label="备注">{{ detailRow.note || '—' }}</n-descriptions-item>
          <n-descriptions-item label="创建时间">{{ detailRow.created_at }}</n-descriptions-item>
        </n-descriptions>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.stats {
  margin-bottom: 16px;
}
.stat-card {
  flex: 1;
  min-width: 150px;
  background: #18181c;
}
.table-card {
  background: #18181c;
}
.batch-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 4px 12px;
  font-size: 13px;
  color: #aaa;
}
</style>
