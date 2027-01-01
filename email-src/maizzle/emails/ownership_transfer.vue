<script setup>
import IdentityEmailLayout from '../components/IdentityEmailLayout.vue'
</script>

<template>
  <IdentityEmailLayout>
    <Section class="px-8 py-10">
      <Heading class="m-0 mb-4 text-3xl font-bold leading-tight text-slate-950">Organization ownership transfer requested</Heading>
      <Text class="m-0 mb-6 text-base leading-7 text-slate-700">Your organization owner has requested to transfer ownership to you. Review the request and confirm it using the secure link below.</Text>
      <Button :href="'{{ url }}'" align="left" class="bg-blue-800 px-6 py-4 text-base font-semibold text-white">Review transfer request</Button>
      <Text class="m-0 mt-6 text-sm leading-6 text-slate-600">If the button does not work, copy this address into your browser:</Text>
      <Text class="m-0 mt-2 break-all text-sm leading-6 text-blue-700"><Raw>{{ url }}</Raw></Text>
      <Text class="m-0 mt-6 text-sm leading-6 text-slate-600">Confirming the request does not transfer ownership immediately. The current owner must complete the transfer within five minutes; the request expires after 30 minutes.</Text>
      <Text class="m-0 mt-4 text-sm leading-6 text-slate-600">If you were not expecting this request, do not use the link and contact your organization owner.</Text>
    </Section>
  </IdentityEmailLayout>
</template>