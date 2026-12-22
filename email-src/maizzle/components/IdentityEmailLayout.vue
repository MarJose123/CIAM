<template>
  <Html lang="en">
    <Head />
    <Tailwind>
      <Body class="m-0 bg-slate-100 font-sans text-slate-900">
        <Container class="mx-auto my-8 w-full max-w-[600px] border border-slate-200 bg-white">
          <Section class="border-t-4 border-blue-600 bg-slate-950 px-8 py-6">
            <Text class="m-0 text-sm font-bold uppercase tracking-[0.16em] text-white">Identity Provider</Text>
          </Section>
          <slot />
          <Section class="border-t border-slate-200 bg-slate-50 px-8 py-6">
            <Text class="m-0 text-sm leading-6 text-slate-700">This is an automated security email. For your protection, do not forward this message or share its link.</Text>
          </Section>
        </Container>
      </Body>
    </Tailwind>
  </Html>
</template>