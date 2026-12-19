// Fake vue-chartjs: a <canvas class="chart-stub" data-labels="N"> where N is the
// number of labels in the chart data, so tests can assert what was plotted.
import { h } from 'vue';

export const Line = {
  name: 'Line',
  props: ['data', 'options'],
  render() {
    return h('canvas', { class: 'chart-stub', 'data-labels': String(this.data?.labels?.length ?? 0) });
  },
};
