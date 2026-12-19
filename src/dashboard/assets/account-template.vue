<template>
    <v-row justify="center" class="ma-0">
        <v-col cols="12" sm="9" md="6" lg="5" class="pa-2">
            <v-card variant="outlined">
                <v-card-title class="pt-5 px-5">
                    {{ session ? 'My account' : 'Sign in to Dashboard' }}
                </v-card-title>

                <v-card-text class="px-5 pb-2">
                    <v-alert v-if="error" type="error" variant="tonal" class="mb-4" role="alert">
                        {{ error }}
                    </v-alert>
                    <v-skeleton-loader v-if="loading" type="list-item-two-line" />
                    <template v-else-if="session">
                        <p>Signed in as <strong>{{ session }}</strong></p>
                        <v-btn v-if="!changingPassword && !isAD && !external" class="mt-4 mr-2" color="primary" variant="outlined"
                            :disabled="pending" @click="openPasswordForm">
                            Change password
                        </v-btn>
                        <v-btn v-if="!changingPassword" class="mt-4" color="primary" variant="flat"
                            :loading="pending" @click="submit('logout')">
                            Sign out
                        </v-btn>
                        <v-form v-else class="mt-4" @submit.prevent="submit('password')">
                            <v-text-field v-model="currentPassword" name="currentPassword" label="Current password"
                                type="password" autocomplete="current-password" maxlength="256"
                                variant="outlined" density="comfortable" :disabled="pending" />
                            <v-text-field v-model="newPassword" name="newPassword" label="New password"
                                type="password" autocomplete="new-password" maxlength="256" hint="10 to 256 characters"
                                persistent-hint variant="outlined" density="comfortable" :disabled="pending" />
                            <v-text-field v-model="confirmPassword" name="confirmPassword" label="Confirm new password"
                                type="password" autocomplete="new-password" maxlength="256" variant="outlined"
                                density="comfortable" :disabled="pending"
                                :error-messages="confirmPassword && confirmPassword !== newPassword ? 'The new passwords do not match.' : ''" />
                            <v-btn type="submit" color="primary" variant="flat" :loading="pending"
                                :disabled="!canChangePassword">
                                Save password
                            </v-btn>
                            <v-btn class="ml-2" variant="text" :disabled="pending" @click="closePasswordForm">
                                Cancel
                            </v-btn>
                        </v-form>
                    </template>
                    <v-form v-else @submit.prevent="submit('login')">
                        <v-text-field v-model="username" name="username" label="Username"
                            autocomplete="username" maxlength="64" variant="outlined" density="comfortable"
                            :rules="[required]" />
                        <v-text-field v-model="password" name="password" label="Password" type="password"
                            autocomplete="current-password" maxlength="256" variant="outlined" density="comfortable"
                            :rules="[required]" />
                        <v-btn type="submit" color="primary" variant="flat" block
                            :disabled="!username.trim() || !password" :loading="pending">
                            Sign in
                        </v-btn>
                    </v-form>
                </v-card-text>
                <v-card-actions class="px-5 pb-4 pt-3">
                    <v-btn variant="text" :href="dashboard">
                        {{ session ? 'Back to Dashboard' : 'Open Dashboard' }}
                    </v-btn>
                </v-card-actions>
            </v-card>
        </v-col>
    </v-row>
</template>

<script>
export default {
    data() {
        return { username: '', password: '', session: null, isAD: false, external: false, dashboard: '/dashboard',
            loading: true, pending: false, error: '', changingPassword: false,
            currentPassword: '', newPassword: '', confirmPassword: '' }
    },
    computed: {
        canChangePassword() {
            return Boolean(this.currentPassword) && this.newPassword.length >= 10 &&
                this.newPassword.length <= 256 && this.newPassword === this.confirmPassword
        }
    },
    async mounted() {
        try {
            const response = await fetch(window.location.pathname.replace(/\/$/, '') + '/session')
            if (!response.ok) throw new Error()
            const data = await response.json()
            this.session = data.username
            this.isAD = data.isAD === true
            this.external = data.external === true
            this.dashboard = data.dashboard
        } catch {
            this.error = 'Could not load your session. Reload the page.'
        } finally {
            this.loading = false
        }
    },
    methods: {
        required(value) {
            return Boolean(value?.trim()) || 'This field is required.'
        },
        openPasswordForm() {
            this.error = ''
            this.changingPassword = true
        },
        closePasswordForm() {
            this.error = ''
            this.changingPassword = false
            this.currentPassword = ''
            this.newPassword = ''
            this.confirmPassword = ''
        },
        async submit(action) {
            if (this.pending) return
            const endpoint = window.location.pathname.replace(/\/$/, '')
            let route = endpoint
            let fields = {}
            if (action === 'password') {
                if (!this.canChangePassword) return
                route += '/password'
                fields = { currentPassword: this.currentPassword, newPassword: this.newPassword,
                    confirmPassword: this.confirmPassword }
            } else if (action === 'logout') {
                route += '/logout'
            } else {
                if (!this.username.trim() || !this.password) return
                fields = { username: this.username.trim(), password: this.password }
            }
            if (!this.$socket?.id) {
                this.error = 'Wait for the Dashboard connection.'
                return
            }
            this.pending = true
            this.error = ''
            try {
                const response = await fetch(route, {
                    method: 'POST',
                    headers: { Accept: 'application/json', 'X-Dashboard-Socket': this.$socket.id },
                    body: new URLSearchParams(fields)
                })
                const data = await response.json()
                if (!response.ok) throw new Error(data.error)
                window.location.assign(data.dashboard)
            } catch (error) {
                this.error = error.message && error instanceof Error && error.name === 'Error'
                    ? error.message : 'Could not continue. Try again.'
                this.password = ''
                this.currentPassword = ''
            } finally {
                this.pending = false
            }
        }
    }
}
</script>
