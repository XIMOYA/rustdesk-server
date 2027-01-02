<!-- admin-ui/src/views/UsersPane.vue：管理客户端账号及登录设置。 -->
<script setup>
import { ref, computed, h, onMounted } from 'vue'
import { createDiscreteApi, NTag, NButton, NPopconfirm, NSpace } from 'naive-ui'
import { api } from '../api'

const { message } = createDiscreteApi(['message'])

const loading = ref(false)
const users = ref([])
const apiOrigin = window.location.origin
const publicApiUrl = ref('')

const createVisible = ref(false)
const form = ref({
  username: '',
  password: '',
  display_name: '',
  email: '',
  note: '',
  is_admin: false,
})
const saving = ref(false)

const pwVisible = ref(false)
const pwGuid = ref('')
const pwValue = ref('')

async function refresh(silent = true) {
  if (!silent) loading.value = true
  try {
    const [u, st] = await Promise.all([api.users(), api.settings()])
    users.value = u.users
    publicApiUrl.value = st.public_api_url || ''
  } catch (e) {
    if (e.unauthorized) return window.location.reload()
    if (!silent) message.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function doCreate() {
  const f = form.value
  if (!f.username.trim() || !f.password) {
    message.warning('用户名和密码不能为空')
    return
  }
  saving.value = true
  try {
    await api.createUser({ ...f, username: f.username.trim() })
    createVisible.value = false
    form.value = { username: '', password: '', display_name: '', email: '', note: '', is_admin: false }
    message.success('用户已创建')
    await refresh()
  } catch (e) {
    message.error(e.message || '创建失败')
  } finally {
    saving.value = false
  }
}

function openPw(row) {
  pwGuid.value = row.guid
  pwValue.value = ''
  pwVisible.value = true
}

async function doPw() {
  if (!pwValue.value) return
  saving.value = true
  try {
    await api.setUserPassword(pwGuid.value, pwValue.value)
    pwVisible.value = false
    message.success('密码已修改')
  } catch (e) {
    message.error(e.message || '修改失败')
  } finally {
    saving.value = false
  }
}

async function toggleStatus(row) {
  try {
    await api.setUserStatus(row.guid, row.status === 1 ? 0 : 1)
    message.success(row.status === 1 ? '已禁用' : '已启用')
    await refresh()
  } catch (e) {
    message.error(e.message || '操作失败')
  }
}

async function doDelete(row) {
  try {
    await api.deleteUser(row.guid)
    message.success('已删除')
    await refresh()
  } catch (e) {
    message.error(e.message || '删除失败')
  }
}

const columns = computed(() => [
  { title: '用户名', key: 'username', width: 130 },
  { title: '显示名', key: 'display_name', width: 130, render: (r) => r.display_name || '—' },
  { title: '邮箱', key: 'email', width: 170, render: (r) => r.email || '—' },
  {
    title: '角色',
    key: 'is_admin',
    width: 80,
    render: (row) =>
      h(NTag, { size: 'small', type: row.is_admin ? 'warning' : 'default' },
        { default: () => (row.is_admin ? '管理员' : '成员') }),
  },
  {
    title: '状态',
    key: 'status',
    width: 80,
    render: (row) =>
      h(NTag, { size: 'small', type: row.status === 1 ? 'success' : 'error' },
        { default: () => (row.status === 1 ? '启用' : '禁用') }),
  },
  { title: '创建时间', key: 'created_at', width: 160 },
  {
    title: '操作',
    key: 'actions',
    width: 240,
    render(row) {
      return h(NSpace, { size: 4 }, () => [
        h(NButton, { size: 'small', quaternary: true, type: 'primary', onClick: () => openPw(row) },
          { default: () => '改密码' }),
        h(NButton, { size: 'small', quaternary: true, onClick: () => toggleStatus(row) },
          { default: () => (row.status === 1 ? '禁用' : '启用') }),
        h(NPopconfirm, { onPositiveClick: () => doDelete(row) }, {
          trigger: () =>
            h(NButton, { size: 'small', quaternary: true, type: 'error' }, { default: () => '删除' }),
          default: () => `确定删除用户 ${row.username}？`,
        }),
      ])
    },
  },
])

onMounted(() => refresh(false))
</script>

<template>
  <div>
    <n-space align="center" :size="10" style="margin-bottom: 14px">
      <n-button size="small" type="primary" @click="createVisible = true">新建用户</n-button>
      <n-button size="small" :loading="loading" @click="refresh(false)">刷新</n-button>
      <n-text depth="3" style="font-size: 12px">
        客户端「设置 → 网络 → API 服务器」填 {{ publicApiUrl || apiOrigin }} 并登录账号后，会同步通讯录和「我的设备」
        <template v-if="!publicApiUrl">（未配置 PUBLIC_API_URL，这里是当前访问地址，请按客户端实际可达的地址替换）</template>
      </n-text>
    </n-space>

    <n-data-table
      :columns="columns"
      :data="users"
      :loading="loading"
      :row-key="(row) => row.guid"
      :bordered="false"
      size="small"
    />

    <!-- 新建用户 -->
    <n-modal v-model:show="createVisible" preset="dialog" title="新建用户" :show-icon="false">
      <n-space vertical :size="10">
        <n-input v-model:value="form.username" placeholder="用户名（客户端登录用）" />
        <n-input v-model:value="form.password" type="password" placeholder="初始密码（至少 4 位）" />
        <n-input v-model:value="form.display_name" placeholder="显示名（可选）" />
        <n-input v-model:value="form.email" placeholder="邮箱（可选）" />
        <n-input v-model:value="form.note" placeholder="备注（可选）" />
        <n-checkbox v-model:checked="form.is_admin">管理员</n-checkbox>
        <n-space justify="end">
          <n-button @click="createVisible = false">取消</n-button>
          <n-button type="primary" :loading="saving" @click="doCreate">创建</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- 改密码 -->
    <n-modal
      v-model:show="pwVisible"
      preset="dialog"
      title="修改密码"
      positive-text="保存"
      negative-text="取消"
      :loading="saving"
      @positive-click="doPw"
    >
      <n-input v-model:value="pwValue" type="password" placeholder="新密码（至少 4 位）" />
    </n-modal>
  </div>
</template>
