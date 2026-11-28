/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * xapp_siem_kpimon: KPIMON xApp of the O-RAN -> SIEM pipeline (Ratti et al., OJCOMS revision).
 * Subscribes to E2SM-KPM on every E2 node and appends every UE-level measurement it receives to a CSV log:
 *     t_arr_us,hdr_t,node,ue_amf,meas_name,values...
 *   t_arr_us : wall-clock arrival of the E2 indication at the xApp [us]
 *   hdr_t    : collectStartTime of the KPM indication header (written by the E2 node)
 *   node     : index of the E2 node in the RIC's node list
 *   ue_amf   : AMF UE NGAP ID of the UE container (ns-O-RAN derives it from the UE IMSI), 0 for other UE-id types
 * The log is the input of the Agent/Forwarder (agent_forwarder_live.py), which selects, normalizes and posts to the SIEM.
 * No control action is ever sent. Built on the FlexRIC xApp API, following FlexRIC's KPM monitor examples.
 * env: SIEM_KPIMON_LOG (default kpimon.csv)
 */
#include "src/xApp/e42_xapp_api.h"
#include "src/util/time_now_us.h"
#include "src/util/e.h"

#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KPM_RAN_FUNC_ID 2
#define MAX_NODES 8

static uint64_t const period_ms = 100;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static FILE* out = NULL;
static volatile sig_atomic_t stop_flag = 0;
static unsigned long long n_lines = 0;

static double rec_val(meas_record_lst_t const* r)
{
  return r->value == REAL_MEAS_VALUE ? r->real_val : (double)r->int_val;
}

static void on_kpm(int node, sm_ag_if_rd_t const* rd)
{
  if (rd == NULL || rd->type != INDICATION_MSG_AGENT_IF_ANS_V0 || rd->ind.type != KPM_STATS_V3_0) return;
  uint64_t const t_arr = time_now_us();
  kpm_ind_data_t const* ind = &rd->ind.kpm.ind;
  unsigned long long const hdr_t = (unsigned long long)ind->hdr.kpm_ric_ind_hdr_format_1.collectStartTime;
  if (ind->msg.type != FORMAT_3_INDICATION_MESSAGE) return;
  kpm_ind_msg_format_3_t const* m3 = &ind->msg.frm_3;

  pthread_mutex_lock(&mtx);
  for (size_t i = 0; i < m3->ue_meas_report_lst_len; i++) {
    ue_id_e2sm_t const* uid = &m3->meas_report_per_ue[i].ue_meas_report_lst;
    unsigned long long const amf = (uid->type == GNB_UE_ID_E2SM) ? (unsigned long long)uid->gnb.amf_ue_ngap_id : 0ULL;
    kpm_ind_msg_format_1_t const* f1 = &m3->meas_report_per_ue[i].ind_msg_format_1;
    if (f1->meas_info_lst_len != f1->meas_data_lst_len) continue;  /* ns-O-RAN: one data item per measurement */
    for (size_t k = 0; k < f1->meas_info_lst_len; k++) {
      meas_type_t const* mt = &f1->meas_info_lst[k].meas_type;
      meas_data_lst_t const* dl = &f1->meas_data_lst[k];
      if (mt->type != NAME_MEAS_TYPE || dl->meas_record_len == 0) continue;
      char* nm = cp_ba_to_str(mt->name);
      fprintf(out, "%llu,%llu,%d,%llu,%s", (unsigned long long)t_arr, hdr_t, node, amf, nm);
      for (size_t j = 0; j < dl->meas_record_len; j++) fprintf(out, ",%g", rec_val(&dl->meas_record_lst[j]));
      fputc('\n', out);
      n_lines++;
      free(nm);
    }
  }
  fflush(out);
  pthread_mutex_unlock(&mtx);
}

#define CB(n) static void cb_##n(sm_ag_if_rd_t const* rd) { on_kpm(n, rd); }
CB(0) CB(1) CB(2) CB(3) CB(4) CB(5) CB(6) CB(7)
static void (*cbs[MAX_NODES])(sm_ag_if_rd_t const*) = {cb_0, cb_1, cb_2, cb_3, cb_4, cb_5, cb_6, cb_7};

/* ---- KPM subscription: report style 4 (UE-level, matching condition), as in FlexRIC's ns-O-RAN examples ---- */
static test_info_lst_t filter_predicate(test_cond_type_e type, test_cond_e cond, int value)
{
  test_info_lst_t dst = {0};
  dst.test_cond_type = type;
  dst.IsStat = TRUE_TEST_COND_TYPE;
  dst.test_cond = calloc(1, sizeof(test_cond_e));
  assert(dst.test_cond != NULL);
  *dst.test_cond = cond;
  dst.test_cond_value = calloc(1, sizeof(test_cond_value_t));
  assert(dst.test_cond_value != NULL);
  dst.test_cond_value->type = INTEGER_TEST_COND_VALUE;
  int64_t* v = calloc(1, sizeof(int64_t));
  assert(v != NULL);
  *v = value;
  dst.test_cond_value->int_value = v;
  return dst;
}

static label_info_lst_t fill_kpm_label(void)
{
  label_info_lst_t l = {0};
  l.noLabel = ecalloc(1, sizeof(enum_value_e));
  *l.noLabel = TRUE_ENUM_VALUE;
  return l;
}

static kpm_act_def_format_1_t fill_act_def_frm_1(ric_report_style_item_t const* report_item)
{
  kpm_act_def_format_1_t ad = {0};
  size_t const sz = report_item->meas_info_for_action_lst_len;
  ad.meas_info_lst_len = sz;
  ad.meas_info_lst = calloc(sz, sizeof(meas_info_format_1_lst_t));
  assert(ad.meas_info_lst != NULL);
  for (size_t i = 0; i < sz; i++) {
    meas_info_format_1_lst_t* m = &ad.meas_info_lst[i];
    m->meas_type.type = NAME_MEAS_TYPE;
    m->meas_type.name = copy_byte_array(report_item->meas_info_for_action_lst[i].name);
    m->label_info_lst_len = 1;
    m->label_info_lst = ecalloc(1, sizeof(label_info_lst_t));
    m->label_info_lst[0] = fill_kpm_label();
  }
  ad.gran_period_ms = period_ms;
  ad.cell_global_id = NULL;
#if defined KPM_V2_03 || defined KPM_V3_00
  ad.meas_bin_range_info_lst_len = 0;
  ad.meas_bin_info_lst = NULL;
#endif
  return ad;
}

static kpm_act_def_t fill_report_style_4(ric_report_style_item_t const* report_item)
{
  kpm_act_def_t a = {.type = FORMAT_4_ACTION_DEFINITION};
  a.frm_4.matching_cond_lst_len = 1;
  a.frm_4.matching_cond_lst = calloc(1, sizeof(matching_condition_format_4_lst_t));
  assert(a.frm_4.matching_cond_lst != NULL);
  a.frm_4.matching_cond_lst[0].test_info_lst = filter_predicate(IsStat_TEST_COND_TYPE, LESSTHAN_TEST_COND, 40);
  a.frm_4.action_def_format_1 = fill_act_def_frm_1(report_item);
  return a;
}

static void on_signal(int s) { (void)s; stop_flag = 1; }

int main(int argc, char* argv[])
{
  char const* path = getenv("SIEM_KPIMON_LOG") ? getenv("SIEM_KPIMON_LOG") : "kpimon.csv";
  out = fopen(path, "w");
  if (out == NULL) { perror(path); return 1; }
  fprintf(out, "t_arr_us,hdr_t,node,ue_amf,meas_name,values...\n");
  fflush(out);
  printf("[siem_kpimon] log %s\n", path);

  fr_args_t args = init_fr_args(argc, argv);
  init_xapp_api(&args);
  sleep(1);
  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  e2_node_arr_xapp_t nodes = e2_nodes_xapp_api();
  assert(nodes.len > 0);
  printf("[siem_kpimon] connected E2 nodes = %d\n", (int)nodes.len);

  sm_ans_xapp_t hndl[MAX_NODES];
  int has[MAX_NODES] = {0};
  for (size_t i = 0; i < nodes.len && i < MAX_NODES; i++) {
    e2_node_connected_xapp_t* n = &nodes.n[i];
    size_t idx = n->len_rf;
    for (size_t k = 0; k < n->len_rf; k++)
      if (n->rf[k].id == KPM_RAN_FUNC_ID) idx = k;
    if (idx == n->len_rf) { printf("[siem_kpimon] node %zu: no KPM\n", i); continue; }
    kpm_ran_function_def_t const* kd = &n->rf[idx].defn.kpm;
    if (kd->ric_report_style_list == NULL || kd->ric_event_trigger_style_list == NULL ||
        kd->ric_report_style_list[0].act_def_format_type != FORMAT_4_ACTION_DEFINITION) {
      printf("[siem_kpimon] node %zu: KPM report style 4 not offered, skipped\n", i);
      continue;
    }
    kpm_sub_data_t sub = {0};
    sub.ev_trg_def.type = FORMAT_1_RIC_EVENT_TRIGGER;
    sub.ev_trg_def.kpm_ric_event_trigger_format_1.report_period_ms = period_ms;
    sub.sz_ad = 1;
    sub.ad = calloc(1, sizeof(kpm_act_def_t));
    assert(sub.ad != NULL);
    *sub.ad = fill_report_style_4(&kd->ric_report_style_list[0]);
    hndl[i] = report_sm_xapp_api(&n->id, KPM_RAN_FUNC_ID, &sub, cbs[i]);
    has[i] = hndl[i].success;
    printf("[siem_kpimon] node %zu: KPM subscription %s\n", i, has[i] ? "ok" : "FAILED");
  }

  while (!stop_flag) usleep(100000);

  /* The simulator may already be gone: unsubscribing would wait for an E2 node that no longer answers.
     The log is complete (flushed after every indication), so the xApp leaves without unsubscribing
     unless SIEM_KPIMON_CLEAN=1. */
  pthread_mutex_lock(&mtx);
  fflush(out);
  printf("[siem_kpimon] stop: %llu lines written\n", n_lines);
  fflush(stdout);
  pthread_mutex_unlock(&mtx);
  if (getenv("SIEM_KPIMON_CLEAN")) {
    for (size_t i = 0; i < nodes.len && i < MAX_NODES; i++)
      if (has[i]) rm_report_sm_xapp_api(hndl[i].u.handle);
    while (try_stop_xapp_api() == false) usleep(1000);
  }
  fclose(out);
  _exit(0);
}
