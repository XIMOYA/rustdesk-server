<script setup>
import { ref, computed, h, onMounted } from 'vue'
import { createDiscreteApi, NButton, NPopconfirm, NSpace } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])
const loading = ref(false)
const groups = ref([])
const newName = ref('')
const renameVisible = ref(false)
const renameGuid = ref('')
const renameName = ref('')

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    groups.value = (await api.groups()).groups
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function createGroup() {
  const name = newName.value.trim()
  if (!name) return
  try {
    await api.createGroup(name)
    newName.value = ''
    message.success('分组已创建')
    await refresh()
  } catch (e) {
    message.error(e.message || '创建失败')
  }
}

function openRename(row) {
  renameGuid.value = row.guid
  renameName.value = row.name
  renameVisible.value = true
}

async function doRename() {
  try {
    await api.renameGroup(renameGuid.value, renameName.value.trim())
    renameVisible.value = false
    message.success('已重命名')
    await refresh()
  } catch (e) {
    message.error(e.message || '重命名失败')
  }
}

async function doDelete(row) {
  try {
    await api.deleteGroup(row.guid)
    message.success('已删除')
    await refresh()
  } catch (e) {
    message.error(e.message || '删除失败')
  }
}

const columns = computed(() => [
  { title: '分组名', key: 'name' },
  { title: '设备数', key: 'members', width: 100 },
  { title: '创建时间', key: 'created_at', width: 180 },
  {
    title: '操作',
    key: 'actions',
    width: 160,
    render: (row) =>
      h(NSpace, { size: 4 }, () => [
        h(
          NButton,
          { size: 'small', quaternary: true, type: 'primary', onClick: () => openRename(row) },
          { default: () => '重命名' }
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => doDelete(row) },
          {
            trigger: () =>
              h(NButton, { size: 'small', quaternary: true, type: 'error' }, { default: () => '删除' }),
            default: () => `确定删除分组「${row.name}」？组内设备会变成未分组`,
          }
        ),
      ]),
  },
])

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" :size="10" style="margin-bottom: 14px">
      <n-input
        v-model:value="newName"
        size="small"
        placeholder="新分组名称"
        style="width: 220px"
        @keyup.enter="createGroup"
      />
      <n-button size="small" type="primary" @click="createGroup">新建分组</n-button>
      <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
    </n-space>

    <n-data-table
      :columns="columns"
      :data="groups"
      :loading="loading"
      :row-key="(row) => row.guid"
      :bordered="false"
      size="small"
    />

    <n-modal
      v-model:show="renameVisible"
      preset="dialog"
      title="重命名分组"
      positive-text="保存"
      negative-text="取消"
      @positive-click="doRename"
    >
      <n-input v-model:value="renameName" maxlength="100" @keyup.enter="doRename" />
    </n-modal>
  </div>
</template>
