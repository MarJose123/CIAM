<template>
  <Html lang="en">
    <Head />
    <Tailwind>
      <Body class="m-0 bg-slate-100 font-sans text-slate-900">
        <Container class="mx-auto my-8 w-full max-w-[600px] overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
          <Section class="border-b border-slate-200 px-8 py-6">
            <Text class="m-0 text-xs font-bold uppercase tracking-[0.18em] text-blue-700">Identity Provider</Text>
          </Section>
          <slot />
          <Section class="border-t border-slate-200 bg-slate-50 px-8 py-6">
            <Text class="m-0 text-xs leading-5 text-slate-600">This is an automated security email. For your protection, do not forward this message or share its link.</Text>
          </Section>
        </Container>
      </Body>
    </Tailwind>
  </Html>
</template>