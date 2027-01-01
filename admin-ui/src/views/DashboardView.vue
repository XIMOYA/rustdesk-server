<script setup>
import { ref } from 'vue'
import DevicesPane from './DevicesPane.vue'
import GroupsPane from './GroupsPane.vue'
import ConnLogsPane from './ConnLogsPane.vue'
import AuditLogsPane from './AuditLogsPane.vue'
import UsersPane from './UsersPane.vue'
import StrategyPane from './StrategyPane.vue'
import ApiKeysPane from './ApiKeysPane.vue'
import UserGroupsPane from './UserGroupsPane.vue'
import SecurityPane from './SecurityPane.vue'
import SmtpPane from './SmtpPane.vue'

const emit = defineEmits(['logout'])
const tab = ref('devices')
</script>

<template>
  <div class="dash">
    <div class="dash-header">
      <span class="title">RustDesk 管理台</span>
      <n-button size="small" quaternary @click="emit('logout')">退出</n-button>
    </div>
    <n-tabs v-model:value="tab" type="line" animated>
      <n-tab-pane name="devices" tab="设备">
        <devices-pane />
      </n-tab-pane>
      <n-tab-pane name="groups" tab="设备分组">
        <groups-pane />
      </n-tab-pane>
      <n-tab-pane name="users" tab="用户">
        <users-pane />
      </n-tab-pane>
      <n-tab-pane name="usergroups" tab="用户组">
        <user-groups-pane />
      </n-tab-pane>
      <n-tab-pane name="strategy" tab="策略">
        <strategy-pane />
      </n-tab-pane>
      <n-tab-pane name="apikeys" tab="API Key">
        <api-keys-pane />
      </n-tab-pane>
      <n-tab-pane name="security" tab="两步验证">
        <security-pane />
      </n-tab-pane>
      <n-tab-pane name="smtp" tab="SMTP">
        <smtp-pane />
      </n-tab-pane>
      <n-tab-pane name="conn" tab="连接日志">
        <conn-logs-pane />
      </n-tab-pane>
      <n-tab-pane name="audit" tab="审计日志">
        <audit-logs-pane />
      </n-tab-pane>
    </n-tabs>
  </div>
</template>

<style scoped>
.dash {
  max-width: 1180px;
  margin: 0 auto;
  padding: 20px 20px 40px;
}
.dash-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
}
.title {
  font-size: 18px;
  font-weight: 600;
}
</style>
