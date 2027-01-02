<!-- admin-ui/src/views/UserGroupsPane.vue：维护用户组成员及其设备组授权。 -->
<script setup>
import { ref, computed, h, onMounted } from 'vue'
import { createDiscreteApi, NTag, NButton, NPopconfirm, NSpace } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])

const loading = ref(false)
const groups = ref([])
const users = ref([])
const devGroups = ref([])
const accessControl = ref(false)
const newName = ref('')

const editVisible = ref(false)
const editGuid = ref('')
const editName = ref('')
const editMembers = ref([])
const editAccess = ref([])
const renameVisible = ref(false)
const renameGuid = ref('')
const renameName = ref('')

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    const [g, u, dg, st] = await Promise.all([
      api.userGroups(),
      api.users(),
      api.groups(),
      api.settings(),
    ])
    groups.value = g.groups
    users.value = u.users
    devGroups.value = dg.groups
    accessControl.value = st.access_control === '1'
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function toggleAccess(v) {
  try {
    await api.setSettings({ access_control: v ? '1' : '0' })
    accessControl.value = v
    message.success(v ? '访问控制已开启' : '访问控制已关闭')
  } catch (e) {
    message.error(e.message || '保存失败')
  }
}

async function create() {
  const name = newName.value.trim()
  if (!name) return
  try {
    await api.createUserGroup(name)
    newName.value = ''
    message.success('用户组已创建')
    await refresh()
  } catch (e) {
    message.error(e.message || '创建失败')
  }
}

function openEdit(row) {
  editGuid.value = row.guid
  editName.value = row.name
  editMembers.value = [...(row.members || [])]
  editAccess.value = [...(row.access || [])]
  editVisible.value = true
}

async function saveEdit() {
  try {
    await api.setUserGroupPermissions(editGuid.value, editMembers.value, editAccess.value)
    editVisible.value = false
    message.success('已保存')
    await refresh()
  } catch (e) {
    message.error(e.message || '保存失败')
  }
}

function openRename(row) {
  renameGuid.value = row.guid
  renameName.value = row.name
  renameVisible.value = true
}
async function doRename() {
  try {
    await api.renameUserGroup(renameGuid.value, renameName.value.trim())
    renameVisible.value = false
    message.success('已重命名')
    await refresh()
  } catch (e) {
    message.error(e.message || '重命名失败')
  }
}

async function doDelete(row) {
  try {
    await api.deleteUserGroup(row.guid)
    message.success('已删除')
    await refresh()
  } catch (e) {
    message.error(e.message || '删除失败')
  }
}

const userOptions = computed(() =>
  users.value.map((u) => ({ label: u.username + (u.display_name ? ` (${u.display_name})` : ''), value: u.guid }))
)
const devGroupOptions = computed(() => devGroups.value.map((g) => ({ label: g.name, value: g.guid })))
const userName = (guid) => users.value.find((u) => u.guid === guid)?.username || guid.slice(0, 8)
const devGroupName = (guid) => devGroups.value.find((g) => g.guid === guid)?.name || guid.slice(0, 8)

const columns = computed(() => [
  { title: '用户组', key: 'name', width: 160 },
  {
    title: '成员',
    key: 'members',
    render: (row) =>
      row.members.length
        ? row.members.map((g) => userName(g)).join('、')
        : '—',
  },
  {
    title: '可访问的设备组',
    key: 'access',
    render: (row) =>
      row.access.length ? row.access.map((g) => devGroupName(g)).join('、') : '—',
  },
  {
    title: '操作',
    key: 'actions',
    width: 230,
    render: (row) =>
      h(NSpace, { size: 4 }, () => [
        h(NButton, { size: 'small', quaternary: true, type: 'primary', onClick: () => openEdit(row) },
          { default: () => '成员 / 授权' }),
        h(NButton, { size: 'small', quaternary: true, onClick: () => openRename(row) },
          { default: () => '重命名' }),
        h(NPopconfirm, { onPositiveClick: () => doDelete(row) }, {
          trigger: () =>
            h(NButton, { size: 'small', quaternary: true, type: 'error' }, { default: () => '删除' }),
          default: () => `确定删除用户组「${row.name}」？`,
        }),
      ]),
  },
])

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" :size="10" style="margin-bottom: 12px">
      <n-switch :value="accessControl" @update:value="toggleAccess" />
      <span style="font-size: 13px">访问控制</span>
      <n-tag v-if="accessControl" type="success" size="small">已开启</n-tag>
      <n-tag v-else size="small">关闭中</n-tag>
      <n-text depth="3" style="font-size: 12px">
        开启后：客户端连接必须带有效的登录 token，且其所属用户组需被授权访问目标设备所在的设备组（设备未分组则不限制）
      </n-text>
    </n-space>

    <n-space align="center" :size="10" style="margin-bottom: 14px">
      <n-input v-model:value="newName" size="small" placeholder="用户组名称" style="width: 200px"
        @keyup.enter="create" />
      <n-button size="small" type="primary" @click="create">新建用户组</n-button>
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

    <n-modal v-model:show="editVisible" preset="dialog" :title="`编辑用户组：${editName}`" :show-icon="false">
      <n-space vertical :size="12">
        <div>
          <div style="margin-bottom: 6px; font-size: 13px">成员（用户）</div>
          <n-select v-model:value="editMembers" multiple :options="userOptions" placeholder="选择用户" />
        </div>
        <div>
          <div style="margin-bottom: 6px; font-size: 13px">可访问的设备组</div>
          <n-select v-model:value="editAccess" multiple :options="devGroupOptions" placeholder="选择设备组" />
        </div>
        <n-space justify="end">
          <n-button @click="editVisible = false">取消</n-button>
          <n-button type="primary" @click="saveEdit">保存</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <n-modal
      v-model:show="renameVisible"
      preset="dialog"
      title="重命名用户组"
      positive-text="保存"
      negative-text="取消"
      @positive-click="doRename"
    >
      <n-input v-model:value="renameName" maxlength="100" @keyup.enter="doRename" />
    </n-modal>
  </div>
</template>
