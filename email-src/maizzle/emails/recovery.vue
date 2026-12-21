<script setup>
import IdentityEmailLayout from '../components/IdentityEmailLayout.vue'
</script>

<template>
  <IdentityEmailLayout>
    <Section class="px-8 py-8 sm:px-10">
      <Heading class="m-0 mb-4 text-2xl font-bold leading-tight text-slate-950">Reset your password</Heading>
      <Text class="m-0 mb-6 text-base leading-7 text-slate-700">A password reset was requested for your identity-provider account. Use the secure link below to choose a new password.</Text>
      <Button :href="'{{ url }}'" align="left" class="rounded-lg bg-blue-700 px-6 py-4 text-base font-semibold text-white">Reset password</Button>
      <Text class="m-0 mt-6 text-sm leading-6 text-slate-600">If the button does not work, copy this address into your browser:</Text>
      <Text class="m-0 mt-2 break-all text-sm leading-6 text-blue-700"><Raw>{{ url }}</Raw></Text>
      <Text class="m-0 mt-6 text-sm leading-6 text-slate-600">If you did not request a reset, ignore this message. Your password will remain unchanged.</Text>
    </Section>
  </IdentityEmailLayout>
</template>