<script setup>
import { ref, onMounted, inject } from "vue";
import { toast } from "bulma-toast";

const $api = inject("$api");
const adversaries = ref([]);
const selectedAdversaryId = ref("");
const abilities = ref([]);

const tell = (message, type) => {
  toast({ message, type, position: "bottom-right", dismissible: true, pauseOnHover: true, duration: 2000 });
};
const getAdversaries = async () => {
  try {
    const { data } = await $api.get("/api/v2/plugins/response/adversaries");
    adversaries.value = data.adversaries;
    selectedAdversaryId.value = data.auto_response;
  } catch (error) {
    tell("Error getting adversaries", "is-danger");
    console.error(error);
  }
};
const getAbilities = async () => {
  try {
    const { data } = await $api.get("/api/v2/plugins/response/abilities");
    abilities.value = data;
  } catch (error) {
    tell("Error getting abilities", "is-danger");
    console.error(error);
  }
};
const saveAutoResponse = async () => {
  try {
    await $api.post("/api/v2/plugins/response/update", {
      adversary_id: selectedAdversaryId.value,
    });
    tell("Saved Response!", "is-success");
  } catch (error) {
    tell("Error saving response", "is-danger");
    console.error(error);
  }
};

onMounted(() => {
  getAdversaries();
  getAbilities();
});
</script>

<template lang="pug">
  
.content
  h2 Response
  p Think of response as the blue version of the stockpile plugin. Specific blue team response actions are stored here as abilities. Instead of adversaries,you'll find defenders, which can be launched on a host to protect it against an attacker.
hr
.content
  .columns
    .column
      .select.is-fullwidth
        select(v-model="selectedAdversaryId")
          option(v-for="adversary in adversaries" :value="adversary.adversary_id") {{ adversary.name }}
        button.button.is-primary.mt-4(@click="saveAutoResponse") Save
    .column.info
      .inner-col
        h3 abilities
        h1 {{ abilities.length}}
      .inner-col
        h3 defenders
        h1 {{ adversaries.length}}

</template>

<style scoped>
.inner-col {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
}
.info {
  display: flex;
  flex-direction: row;
  align-items: center;
  justify-content: space-around;
}
</style>
