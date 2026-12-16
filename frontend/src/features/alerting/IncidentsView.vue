<template>
  <div class="page-view animate-fade-in">
    <section class="page-hero">
      <div class="page-hero-body">
        <div class="page-hero-copy">
          <span class="page-hero-eyebrow">Alerting</span>
          <h1>Incidents</h1>
          <p class="page-hero-sub">
            What is wrong right now: alerts grouped per container or node, with who is on it and how it ended.
            You see the containers your account may see.
          </p>
        </div>
      </div>
      <div class="page-hero-mesh" aria-hidden="true"></div>
    </section>
    <IncidentsPanel />
  </div>
</template>

<script setup>
import IncidentsPanel from './IncidentsPanel.vue';
</script>
