// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// A copy of data/page-exclusions.toml, which says where each name comes from. Do not edit it: change that file, and
// tests/page-exclusions.test.mjs says what this one has to be.
// cspell:disable
export const NETWORK_NAMES = `
  asusrouter.com corp fritz.box intranet linksyssmartwifi.com localdomain miwifi.com myfritz.net myqnapcloud.com
  nabu.casa orbilogin.com plex.direct private quickconnect.to router.asus.com routerlogin.com routerlogin.net
  speedport.ip synology.me tplinklogin.net tplinkmodem.net tplinkrepeater.net tplinkwifi.net ts.net ui.direct
`;
export const HOST_LABELS = {
    banking: "finance",
    correo: "messaging",
    ebanking: "finance",
    email: "messaging",
    ibanking: "finance",
    mail: "messaging",
    messagerie: "messaging",
    mychart: "health",
    netbanking: "finance",
    onlinebanking: "finance",
    owa: "messaging",
    poczta: "messaging",
    posta: "messaging",
    roundcube: "messaging",
    webmail: "messaging",
    zimbra: "messaging",
};
export const AUTOCOMPLETE = `
  current-password new-password one-time-code
`;
export const FIELD_PARTS = `
  cardnumber ccnumber contrasena creditcard kennwort motdepasse onetimecode onetimepass passcode passwd password
  passwort securitycode verificationcode
`;
export const FIELD_WORDS = `
  2fa csc cvc cvv iban mfa otp pin pwd tan totp
`;
export const PRIVATE_PAGE_HOST_LABELS = `
  account accounts auth billing checkout id identity idp login logon oauth password passwords pay payment payments
  signin sso
`;
export const PRIVATE_PAGE_PATH_SEGMENTS = `
  2fa auth authenticate billing change-password change_password check-out check_out checkout forgot-password
  forgot_password log-in log_in login logon mfa oauth oauth2 otp passwd password passwords pay payment payments
  reset-password reset_password saml sign-in sign_in signin signon sso totp two-factor two_factor wp-login
`;
export const SITES = {
    finance: `
  2checkout.com 3dsecure.io 53.com abnamro.nl absa.co.za accessbankplc.com addiko.com adyen.com affirm.com
  afterpay.com alipay.com ally.com alrajhibank.com.sa americanexpress.com asnbank.nl authorize.net avanza.se
  banamex.com bancointer.com.br bancosantander.es bancsabadell.com bank bank.in bankcomm.com bankmandiri.co.id
  bankmellat.ir bankofamerica.com banorte.com banquepopulaire.fr barclaycard.co.uk bawagpsk.com bb.com.br bbva.com.co
  bbva.es bbva.mx bendigobank.com.au blik.com bmi.ir bmo.com bnpparibas.net bnpparibas.pl bnpparibasfortis.be boc.cn
  bochk.com boursobank.com bradesco.com.br braintreegateway.com bri.co.id bunq.com canarabank.com capitalone.com
  capitecbank.co.za cardinalcommerce.com chase.com checkout.com cic.fr cimbclicks.com.my citi.com citizensbank.com
  co-opbank.co.ke co-operativebank.co.uk comdirect.de computop.com consorsbank.de cred.club credem.it
  credit-agricole.fr credit-agricole.pl creditkarma.com creditmutuel.fr cybersource.com dana.id danskebank.dk
  danskebank.no danskebank.se datatrans.com daviplata.com deutsche-bank.de discover.com discovery.co.za dkb.de dnb.no
  easybank.at elster.de enpara.com equifax.com equitybankgroup.com etrade.com eurobank.gr experian.com fidelity.com
  fineco.it finecobank.com firstbanknigeria.com firstdirect.com flutterwave.com fnb.co.za fortuneo.fr gazprombank.ru
  gcash.com grab.com/pay groww.in halifax.co.uk hangseng.com hellobank.fr hl.co.uk hsbc.co.uk hsbc.com.hk hsbc.com.mx
  huntington.com ibanka.hr ibercaja.es ideal.nl idfcfirstbank.com impots.gouv.fr indusind.com ing.be ing.com.au
  ing.com.tr ing.de ing.it ing.nl ing.pl ing.ro ingbank.pl insurance inter.co interac.ca intesasanpaolo.com
  intuit.com ipko.pl isbank.com.tr jcb.co.jp jp-bank.japanpost.jp kakaopay.com kbc.be kbstar.com kcbgroup.com
  kebhana.com key.com kiwibank.co.nz klarna.com kotak.com krungsri.com krungthai.com kuda.com kutxabank.es
  labanquepostale.fr lansforsakringar.se lcl.fr ledger.com lydia-app.com macquarie.com.au marcus.com mashreqbank.com
  mastercard.com maya.ph maybank2u.com.my mbbank.com.vn mbway.pt mercadopago.com mercadopago.com.ar
  mercadopago.com.br mercadopago.com.mx merrilledge.com metamask.io metrobankonline.co.uk millenniumbcp.pt mint.com
  mizuhobank.co.jp mobilepay.dk mollie.com momo.vn monarchmoney.com moneta.cz moneygram.com monobank.ua monzo.com
  mtb.com mtn.com/momo naranjax.com nationwide.co.uk natwest.com navyfederal.org nequi.com.co neteller.com nets.eu
  nordnet.se norisbank.de npci.org.in onlinesbi.sbi opayo.co.uk opayweb.com openbank.es otpbank.ro ovo.id paddle.com
  pagseguro.uol.com.br papara.com particuliers.sg.fr pay.amazon.com pay.google.com paygate.net payments.amazon.com
  payoneer.com paypal.com paypay.ne.jp payplug.com paystack.com paytm.com payu.com pbc.gov.cn permanenttsb.ie
  phonepe.com picpay.com pingan.com plaid.com pnbindia.in pnc.com policybazaar.com postbank.de poste.it postepay.it
  postfinance.ch privat24.ua przelewy24.pl psbc.com ptsb.ie publicbank.com.my pumb.ua qiwi.com qnb.com qnb.com.tr
  questrade.com rabobank.nl raiffeisen.at raiffeisen.ro raiffeisen.ru raiffeisenbank.rs rakuten-bank.co.jp
  rakuten-card.co.jp razorpay.com rb.cz rbcroyalbank.com regions.com remitly.com resonabank.co.jp riyadbank.com
  safaricom.co.ke saferpay.com sagepay.com santander.co.uk santander.com.ar santander.com.br santander.com.mx
  santander.pl santander.pt satispay.com sberbank.com sberbank.ru sbisec.co.jp scalable.capital schufa.de schwab.com
  scotiabank.com seb.se serasa.com.br shinhan.com simplii.com skandia.se skrill.com smbc-card.com snsbank.nl sofi.com
  sparebank1.no sparkasse.at sparkasse.de squarecdn.com squareup.com stcbank.com.sa stgeorge.com.au stripe.com
  stripe.network swedbank.se synchrony.com tangerine.ca targobank.de tax.service.gov.uk tbank.ru teb.com.tr
  techcombank.com tinkoff.ru toss.im tossbank.com traderepublic.com transunion.com trezor.io triodos.nl truemoney.com
  truist.com tsb.co.uk tymebank.co.za unicajabanco.es unicredit.it unicreditbank.cz unionbankofindia.co.in
  unionpay.com usaa.com usbank.com vanguard.com venmo.com viabcp.com vipps.no virginmoney.com visa.com volksbank.de
  vr.de vtb.ru wallee.com wallet.google.com wealthsimple.com wellsfargo.com westernunion.com wise.com worldpay.com
  worldremit.com yape.com.pe yapikredi.com.tr yesbank.in ynab.com yoomoney.ru zaba.hr zellepay.com zenithbank.com
  zerodha.com 1link.net.pk aaib.com abchina.com abe.com.eg abiinational.net absa.africa absabank.co.ke acba.am
  acledabank.com.kh activobank.pt adcb.com aep.ae afrilandfirstbank.com agranibank.org agribank.com.vn aib.ie
  airbank.cz akbank.com akbl.com.pk aktia.fi alandsbanken.ax albaraka.com alfabank.by alif.tj aliorbank.pl
  aloqabank.uz alpha.gr amp.com.au andbank.com anz.co.nz anz.com.au apsbank.com.mt arabbank.com argenta.be
  armswissbank.am artsakhbank.am arubabank.com asb.co.nz atfx.com atfxwealth.com atticabank.gr attijariwafabank.com
  aub.com.ph avarda.com avvillas.com.co axi.com azaniabank.co.tz baac.or.th bakai.kg banadesa.hn bancaintesa.rs
  bancamediolanum.it bancatransilvania.ro banco.bradesco bancoagrario.gov.co bancoagricola.com bancoazteca.com.mx
  bancobai.ao bancobpm.it bancobu.com bancocajasocial.com bancochile.cl bancociudad.com.ar bancodebogota.com
  bancodeoccidente.com.co bancodevenezuela.com bancoeconomico.ao bancoestado.cl bancoguayaquil.com
  bancointernacional.com.ec bancolombia.com bancom.pe bancomext.com bancomontepio.pt bancopatagonia.com.ar
  bancoplata.mx bancoripley.cl bancoripley.com.pe bancosol.com.bo bancounion.com.bo baneco.com.bo banesco.com
  banesco.com.do banesco.com.pa bangkokbank.com bank-daiwa.co.jp bank.no bankacredins.com bankalfalah.com
  bankaustria.at bankbic.na bankbsi.co.id bankchb.com bankfab.com bankgaborone.co.bw bankhapoalim.co.il bankin.fo
  bankinter.com bankmassad.co.il bankmillennium.pl bankmuamalat.co.id banknorwegian.no bankofbaku.com
  bankofireland.com bankofpalestine.com bankofscotland.co.uk bankrbk.kz bankrespublika.az banksinarmas.com
  bankwest.com.au bankwindhoek.com.na banquehavilland.com banquelaurentienne.ca banquemisr.com banquezitouna.com
  banregio.com barclays.co.uk barclays.com bawag.at bbacbank.com bbsfbank.com bbva.com bbva.com.uy bbva.pe bca.co.id
  bci.cl bcie.org bcm.com.mo bcp.com.bo bcr.ro bdo.com.ph belapb.by belarusbank.by belfius.be belgazprombank.by
  berekebank.kz berenberg.de bfc.com.ve bgl.lu bhu.net biat.com.tn bice.cl bil.com binance.com binx.hu bisa.com
  bithumb.com bitmex.com bitso.com bitstamp.net bizum.es bkt.com.al blockchain.com blombank.com bluorbank.lv
  bms-sa.ml bmsc.com.bo bn.com.pe bna.com.ar bnb.by bncenlinea.com bni.co.id bni.co.mz bni.mg bnl.it bnpparibas.dz
  bnpparibasfortis.com bnz.co.nz boaghana.com boc.lk bok.com.pk bot.com.tw bov.com bpc.ao bper.it bph.pl bpi.com.ph
  bracbank.com brd.ro brubank.com bslbank.com bso.com.sy bt.com.tn btb.az btcc.com buh.ht butterfieldgroup.bm
  byblosbank.com c6bank.com.br ca-egypt.com caisse-epargne.fr caixa.gov.br caixabank.cat caixabank.es calbank.net
  capitalbankhaiti.com cash.app cathaybk.com.tw cbk.com cbs-bank.sy cca-bank.com ccb.com cec.ro cfgbank.com cgd.pt
  chambank.com chime.com chinabank.ph cibc.com cibeg.com cimb.com cimbniaga.co.id citadele.lv citicbank.com
  cm-arkea.com cmbchina.com coinbase.com coincheck.com coinjar.com coinsquare.com combank.lk commbank.com.au
  commerzbank.com commerzbank.de compartamos.com.mx conversebank.am corporacionbi.com cpe-fund.com crdbbank.co.tz
  crediabank.com credit-agricole.com credit-suisse.com creditlibanais.com creditoagricola.pt creditruralgn.com
  crelan.be crypto.com csas.cz csob.cz cultura.no danamon.co.id danskebank.com davivienda.com db.com dbs.com.sg
  degroofpetercam.be denizbank.com desjardins.com dexia.com dhakabankltd.com dib.ae dskbank.bg dukhanbank.com
  dzbank.com dzbank.de ebl.com.bd eblf.com ecobank.com emiratesnbd.com erste.pl erstebank.at erstebank.hr
  erstebank.hu erstebank.me erstegroup.com eskhata.com eurobank-direktna.rs everestbankltd.com eximbank.ro
  fanniemae.com fidelitybank.ng finabanknv.com fincombank.com fio.cz firstcitizenstt.com fna.gov.co forte.kz
  freddiemac.com freedomholdingcorp.com fubon.com fxpro.com galaxiamoneytree.co.kr galicia.ar garantibbva.com.tr
  gemini.com gfh.com ghbank.co.th globalimebank.com gmo-pg.com goldmansachs.com golomtbank.com grameenbank.org.bd
  granitbank.hu group.bnpparibas groupebcp.com gruposupervielle.com gtbank.com hakrinbank.com halkbank.com.tr
  halkbank.gov.tm halykbank.ge halykbank.kz hamkorbank.uz handelsbanken.se hbl.com heartland.co.nz hederbank.no
  hipotecario.com.ar hnb.lk holvi.com home.barclays home.saxo hpb.hr hsbc.com hsbc.com.mt htx.com ibanfirst.com
  ibk.co.kr ibl.com.lb icabanken.se icbc.com.ar icbc.com.cn imbank.co.kr inecobank.am inicis.com
  interactivebrokers.com interbank.pe intesasanpaolobank.al iombank.com islandsbanki.is isybank.com itau.cl
  itau.com.br jibunbank.co.jp jordanislamicbank.com jpmorganchase.com jtbank.cz jyskebank.dk kakaobank.com
  kapitalbank.az kasikornbank.com kaspi.kz kb.cz kcp.co.kr kentbank.hr kfw.de kh.hu khanbank.com kraken.com
  kredobank.com.ua kuna.io landbank.com laurentianbank.ca leabank.es leabank.fi leabank.no leobank.az leumi.co.il
  lgt.com lhv.ee libertybank.ge librabank.ro lightyear.com llb.li lloydsbank.com lombardmalta.com lombardodier.com
  lpbank.com.vn luminor.ee luno.com macquarie.com macro.com.ar maib.md mbank.pl mbhbank.com mediobanca.com
  medirect.com.mt megabank.com.tw mercantilbanco.com mercury.com metrobank.com.ph micb.md millenniumbim.co.mz
  minna-no-ginko.com mizuho-fg.co.jp mizuho-sc.com mobiasbanca.md mobilians.co.kr morabanc.ad morganstanley.com
  mps.it mufg.jp n26.com nab.com.au nabilbank.com nbc.ca nbe.com.eg nbg.gr nbk.com nbs.sd nbu.uz nedbank.co.ls
  nedbank.co.mz nedbank.co.sz nedbank.co.za nedbank.co.zw netbank.hu netbk.co.jp nexigroup.com nextbank.com.tw nlb.mk
  nlb.si nomura.com nonghyup.com nordea.com nordea.dk nordea.fi nordea.no nordea.se novabanka.com novobanco.com
  novobanco.pt nsb.lk nu.com.ar nu.com.co nu.com.mx nubank.com.br nykredit.com oberbank.at obos.no ocbc.com okx.com
  op.fi orient-bank.com oschadbank.ua otpbank.hu otpbanka.hr pagbrasil.com pagopa.gov.it pagopa.it paob.com.hk
  pashabank.az pashabank.ge paypay-bank.co.jp pbz.hr pcb.mk pekao.com.pl pentabank.sk pichincha.com pictet.com
  piraeusbank.gr pkobp.pl pnb.com.ph pnbbanka.eu polarisbanklimited.com popularenlinea.com postbank.bg
  postovabanka.sk ppfbanka.cz primabanka.sk priorbank.by privatbank.ua procreditbank-kos.com procreditbank.ge
  produbanco.com produbanco.com.ec provincial.com pss.sk rabitabank.com raiffeisen-kosovo.com raiffeisen.al
  raiffeisen.ch raiffeisen.hu rakbank.ae rakuten-sec.co.jp rawbank.cd rbb.com.np rbc.com rbs.co.uk republicghana.com
  republictt.com revolut.com rietumu.lv robinhood.com rothschildandco.com rupalibank.org sacombank.com.vn
  safra.com.br sahambank.com sampath.lk santander.cl santander.com santander.com.uy sbanken.no sbpayment.jp
  sbsbank.co.nz sc.com scb.co.th scbbank.sr scbvietnam.com scotiabank.com.uy seb.lv sebgroup.com securitybank.com
  sensebank.com.ua seylan.lk shinseibank.com sib.ae skb.si slsp.sk smbc.co.jp smfg.co.jp smn.no smth.jp snn.no
  societegenerale.com.gh sogebank.com sonalibank.com.bd sparkasse.mk spsbbank.sr spv.no stanbicbank.co.ug
  standardbank.co.za standardbank.com starlingbank.com statebank.pl.so swedbank.com sydbank.com sydbank.dk
  tadhamonbank.com tatrabanka.sk tb.by tbb.ee tbbank.gov.tm tbibank.bg tbibank.com tbibank.ro tcb-bank.com.tw td.com
  tfeb.gov.tm tiib.com tiranabank.al triodos.com tsb.co.nz u-bank.net uala.com.ar ubagroup.com ubb.bg ubs.com
  ukrsibbank.com unibank.am unibankhaiti.com unicredit.ro unicreditbulbank.bg unicreditgroup.eu unionbank.al
  unionbankng.com uniswap.org uob.co.th uob.com.vn uobgroup.com up.com.au upbit.com upgrade.com urbo.lt uzumbank.uz
  vakifbank.com.tr venga.com veritrans.co.jp vietcombank.com.vn vivid.money vpbank.com vpbank.com.vn vub.sk
  webank.com webull.com westpac.com.au whitebit.com wirexapp.com wooribank.com xtb.com yettelbank.rs
  ziraatbank.com.tr zkb.ch zondacrypto.com zugerkb.ch
`,
    health: `
  1177.se 1mg.com 23andme.com 39.net 7cups.com acibadem.com.tr adeslas.es aetna.com aidshilfe.de aidsmap.com
  alodokter.com altibbi.com alz.org ameli.fr amwell.com anthem.com aok.de apollo247.com apollopharmacy.in aponeo.de
  apopro.dk apotea.se apotheek.nl apotheken-umschau.de apteka.ru babycenter.com babycentre.co.uk barmer.de bcbs.com
  bedsider.org betterhelp.com bluecrossma.org blueshieldca.com bpjs-kesehatan.go.id brook.org.uk bupa.co.uk bupa.com
  bupa.com.au calm.com caloo.jp canada.ca/en/public-health cancer.gov cancer.net cancer.org cancerresearchuk.org
  cdc.gov cerebral.com chemistwarehouse.com.au chunyuyisheng.com cigna.com clalit.co.il clevelandclinic.org
  clicks.co.za clinics-app.com clue.app concordia.ch cowin.gov.in csid.ro css.ch cuf.pt cuidateplus.marca.com cz.nl
  deutsche-depressionshilfe.de deximed.de diabetes.org diabetes.org.uk dischem.co.za dkv.es docdoc.ru docmorris.de
  doctissimo.fr doctolib.de doctolib.fr doctolib.it doctoralia.com.br doctoralia.com.mx doctoralia.es
  doctoranywhere.com doctorondemand.com doktor.se doktortakvimi.com dosfarma.com doz.pl drauziovarella.uol.com.br
  drmax.cz drmax.sk drogaraia.com.br drogasil.com.br drugs.com dxy.cn dxy.com echo.co.uk eeszt.gov.hu emias.info
  enabiz.gov.tr epark.jp epic.com everydayhealth.com express-scripts.com fahorro.com familydoctor.com.cn flo.health
  forhers.com gemini.pl gesund.bund.de gesundheit.gv.at gesundheitsinformation.de gesundheitskasse.at
  gezondheidenwetenschap.be goodoc.co.kr goodrx.com gosuslugi.ru/health guahao.com halodoc.com haodf.com
  hapvida.com.br has-sante.fr hazipatika.com headspace.com health.harvard.edu health.kr healthcare.gov
  healthdirect.gov.au healthengine.com.au healthgrades.com healthhub.sg healthify.nz healthline.com heart.org
  heilsuvera.is hellobacsi.com helloclue.com hellodoctor.co.za hellodoctor.com.ph hellosehat.com helpguide.org
  helsedirektoratet.no helsenorge.no helsi.me hidoc.co.kr hims.com hioscar.com hira.or.kr hiv.gov hkk.de
  hotdoc.com.au hse.ie humana.com humanitas.it ikk-classic.de imss.gob.mx issste.gob.mx ivg.gouv.fr
  iwantprepnow.co.uk jameda.de jk.cn kaiserpermanente.org kanta.fi kidshealth.org kkh.de klikdokter.com kp.org
  krebshilfe.de krebsinformationsdienst.de kry.se labcorp.com livi.co.uk livi.fr luxmed.pl lybrate.com
  maccabi4u.co.il macmillan.org.uk maiia.com managemyhealth.co.nz maple.ca mawid.moh.gov.sa mayoclinic.org mdlive.com
  medibank.com.au medicalnewstoday.com medicalnote.jp medicalpark.com.tr medicare.gov medicare.gov.au medicover.pl
  medikamente-per-klick.de medley.life medlife.ro medlineplus.gov medonet.pl medscape.com mehilainen.fi
  memorial.com.tr menzis.nl merckmanuals.com meuhedet.co.il mfine.co mgen.fr mhrs.gov.tr mijngezondheid.net
  minacolor.com minhavida.com.br minsa.gob.pe miodottore.it monespacesante.fr msdmanuals.com mutuelle.fr
  my-personaltrainer.it mychart.com mychart.org mydawa.com mypersonaltrainer.it nct.org.uk netdoktor.at netdoktor.de
  netdoktor.dk netmeds.com nhi.no nhis.or.kr nhs.scot nhs.uk nhs.wales nhsinform.scot nih.gov onemedical.com
  onlymyhealth.com onmeda.de optum.com osde.com.ar ourbodiesourselves.org pacjent.gov.pl paginemediche.it
  passeportsante.net patient.info pharmacy pharmacy2u.co.uk pharmeasy.in pillpack.com planetesante.ch
  plannedparenthood.org pobpad.com poz.com practo.com prodoctorov.ru profamilia.de psychologytoday.com qare.fr
  questdiagnostics.com reginamaria.ro riteaid.com ro.co rxlist.com salud.gob.mx salute.gov.it sanidad.gob.es
  sanitas.com santagostino.it sante.fr sante.gouv.fr sberhealth.ru sehhaty.sa servicesaustralia.gov.au/medicare
  sh24.org.uk shop-apotheke.com sns24.gov.pt sundhed.dk sundrug-online.com superdrug.com/health swica.ch tabletki.ua
  talkspace.com teladoc.com teleclinic.com terveyskirjasto.fi terveystalo.com thebody.com thebump.com tht.org.uk
  thuisarts.nl tk.de tommys.org topdoctors.es tuasaude.com uhc.com ulekare.cz unimed.coop.br unitedhealthgroup.com
  va.gov/health-care verywellhealth.com verywellmind.com vezeeta.com vgz.nl vidal.fr vinmec.com vitals.com
  webbeteg.hu webmd.com webteb.com whattoexpect.com who.int www.gov.br/saude zilverenkruis.nl znamylekar.cz
  znanylekarz.pl zocdoc.com 1slimnica.lv 366.ru 57357.org add.ua adkhospital.mv agandreashosp.gr aiims.edu
  akademiska.se akhwien.at alameda-hc.com almakassed.org amavita.ch amerikanhastanesi.org amirihospital.com anc.ua
  apotek1.no apoteket.se apotekhjartat.se apoteksgruppen.se apteka911.ua aptekanevis.ru austin.org.au aversi.ge
  avh.org azp.sr bahn-bkk.de banadirhospital.com barzilaimc.org.il bcchf.ca behman.com benavides.com.mx
  benhvien108.vn benu.cz benu.eu big-direkt.de birdembd.org bkk-akzo.de bkk24.de bkus.lv bnitm.de boots.com bordet.be
  bulovka.cz bumrungrad.com buy-ritedrugs.com bvxanhpon.vn camsakurasehir.saglik.gov.tr catena.ro cchp.ru ccm.mc
  charite.de chctasmania.com childrenshospital.ab.ca chl.lu chpg.mc chrishanibaragwanathhospital.co.za
  chu-mustapha.dz chuibnrochd.ma churabat.ma chuso.tg chuv.ch clinicaalemana.cl clstjean.be cpzp.cz cruzverde.cl
  curative.com cvs.com dak.de dhulikhelhospital.org dittapotek.no dozapotek.se drmax.eu drogariaspacheco.com.br
  durdans.com eapteka.ru einstein.br eiransairaala.fi elezabypharmacy.com erasme.be erastogaertner.com.br erhk.org
  evaggelismos-hosp.gr farmacia.hr farmaciasahumada.cl farmaciasdesimilares.com farmacity.com farmashop.com.uy
  farmatodo.com.co farmatodo.com.mx farmatodo.com.ve feofaniya.org floridablue.com fmcabeokuta.com fnmotol.cz
  frederiksberghospital.dk fujiyakuhin.co.jp galmi.org garrahan.gov.ar gentoftehospital.dk gljz.hr goodpharm.co.il
  greattree.com.tw groupeproxim.ca gustaveroussy.fr gvkg.ru h.u-tokyo.ac.jp hadassah.org.il haydom.no hc.edu.uy
  hc.fm.usp.br hcz.ma healthmart.com helpnet.ro helsana.ch helse-bergen.no herlevhospital.dk hfh.com.vn hkah.org.hk
  hmc.mil.ar hndonka.com hopital-lariboisiere.aphp.fr hopitalnationalabd.com hospital.fju.edu.tw hospital.luke.ac.jp
  hospitalclinic.org hospitaldeclinicas.uba.ar hospitaldejesus.com.mx hospitalitaliano.org.ar hospitalmaciel.com.uy
  hospitals.aku.edu hoteldieu.aphp.fr huc.gob.ve hug.ch icesp.org.br ieo.it igmh.gov.mv ijn.com.my imh.com.sg
  incmnsz.mx intermed.mn jdwnrh.gov.bt jordan-hospital.com karolinska.se kbc-zagreb.hr kbcsm.hr kbd.hr kbth.gov.gh
  kcnis.rs kcs.ac.rs kfh.rw khmh.bz kkh.com.sg klinikum-klagenfurt.at knh.or.ke konex.com.ua lacorhospital.org
  laiko.gr lasuth.org.ng lawtons.ca leumit.co.il lloydspharmacy.com lslp.mohw.gov.tw makatimed.net.ph massgeneral.org
  mater.ie mayohospital.gop.pk med.jrc.or.jp medfirst.com.tw mengohospital.org mifarma.com.pe mountsinai.org
  mpilohospital.org muh.org.au multipharma.be nahdionline.com nairobihospital.org nams.org.np nfz.gov.pl
  nhathuocankhang.com nhathuoclongchau.com.vn nibps.org nimhans.ac.in nmskb.cz ntuh.gov.tw nuh.com.sg
  numark-pharmacy.co.uk ob-valdoltra.si ohmatdyt.com.ua ospedalebambinogesu.it ospedaleniguarda.it oys.fi ozp.cz
  pantirapih.or.id pereirarossell.gub.uy pgh.gov.ph pgnp.gr pharmabest.com pharmaciepopulaire.ch pharmacity.vn
  pharmaprix.ca phc.gov.ph pib-nio.pl pilulka.cz pims.gov.pk pitiesalpetriere.aphp.fr planetazdorovo.ru pmwh.gov.np
  podorozhnyk.com policlinicogemelli.it psshp.fi pukzh.ch qsut.gov.al rbp213.cz regionaalhaigla.ee rexall.ca rigla.ru
  rigshospitalet.dk rosepharmacy.com rotunda.ie rscm.co.id rvth.org saas.ad sah.org.au salcobrand.cl sanitas.es
  santa.lt santpaubarcelona.org saudigermanhealth.com scjarad.ro scr.md sgnhc.org.np sheba.co.il shimagekanaika.jp
  shoppersdrugmart.ca shskuk.rks-gov.net si.mahidol.ac.th sickkids.ca sidra.org sklif.mos.ru slandshospitaal.sr
  smutm.ro sodersjukhuset.se spital-copii-timisoara.info spitalultichilesti.ro starship.org.nz stjames.ie
  stjohneyehospital.org stlukes.com.au stolav.no stradini.lv super-pharm.co.il surppirgic.com svhs.org.au
  svzsuriname.org szmc.org.il thbatti.health.gov.lk tmc.edu tth.gov.gh ttsh.com.sg ukaachen.de ukc-mb.si ukcs.ba
  ulssm.min-saude.pt union.sk unlp.sk unn.no usthospital.com.ph usz.ch uth.gov.zm uzgent.be vallhebron.com
  vilkpedesligonine.lt vozp.cz waikatodhb.health.nz walgreens.com walterreed.tricare.mil well.co.uk
  wizardpharmacy.com.au womenscollegehospital.ca yfdyf.cn yliopistonapteekki.fi zpmvcr.cz zxhospital.com
`,
    password_manager: `
  1password.ca 1password.com 1password.eu 2fas.com account.apple.com account.microsoft.com accounts.google.com
  appleid.apple.com auth0.com authy.com bitwarden.com bitwarden.eu buttercup.pw dashlane.com duo.com duosecurity.com
  enpass.io ente.io/auth heylogin.com jumpcloud.com keepass.info keepassxc.org keepersecurity.com keepersecurity.eu
  keeweb.info lastpass.com login.live.com login.microsoftonline.com logmeonce.com myaccount.google.com nordpass.com
  okta.com onelogin.com padloc.app passbolt.com passpack.com passwords.google.com passwork.pro psono.com psono.pw
  roboform.com stickypassword.com teampassword.com truekey.com uniqkey.eu vault.zoho.com vault.zoho.eu zohovault.com
`,
    messaging: `
  abv.bg bsky.app/messages chat.google.com chat.reddit.com chat.zalo.me citromail.hu connect.xfinity.com
  countermail.com discord.com/channels/@me disroot.org e.mail.ru email.163.com email.bol.uol.com.br email.freenet.de
  email.ionos.com email.ionos.de email.seznam.cz email.t-online.de email.uol.com.br exmail.qq.com
  facebook.com/messages facebook.com/messenger_media fastmail.com freemail.hu freenet.de/mail getsession.org
  gmail.com gmx.at gmx.ch gmx.com gmx.de gmx.fr gmx.net hangouts.google.com hey.com hotmail.com hushmail.com i.ua
  icloud.com imo.im inbox.eu inbox.lv instagram.com/direct kakaotalk.com keybase.io kolabnow.com laposte.net line.me
  linkedin.com/messaging mail.126.com mail.163.com mail.aol.com mail.com mail.daum.net mail.ee mail.google.com
  mail.libero.it mail.naver.com mail.qq.com mail.rambler.ru mail.rediff.com mail.sina.com.cn mail.sohu.com
  mail.terra.com.br mail.tiscali.it mail.ukr.net mail.virgilio.it mail.walla.co.il mail.yahoo.co.jp mail.yahoo.com
  mail.yandex.com mail.yandex.ru mail.zoho.com mail.zoho.eu mailbox.org mailfence.com max.ru meet.google.com
  messagerie.orange.fr messagerie.sfr.fr messages.google.com messenger.com migadu.com nextdoor.com/inbox
  ok.ru/messages olvid.io outlook.cloud.microsoft outlook.com outlook.live.com outlook.office.com
  outlook.office365.com poczta.interia.pl poczta.o2.pl poczta.onet.pl poczta.wp.pl posteo.de proton.me protonmail.com
  reddit.com/chat reddit.com/message riseup.net runbox.com signal.org simplex.chat skype.com soverin.com
  startmail.com superhuman.com teams.cloud.microsoft teams.live.com teams.microsoft.com threads.com/messages
  threema.ch threema.com tiktok.com/messages touch.mail.ru tuta.com tutanota.com twitter.com/messages viber.com
  vk.com/im vk.ru/im voice.google.com web.de web.whatsapp.com webex.com webmail.aruba.it wechat.com weixin.qq.com
  wire.com wx.qq.com wx2.qq.com x.com/i/chat x.com/messages zimbra.free.fr zoho.com/mail zoom.com zoom.us
`,
    help: `
  113.nl 116111.pl 116sos.pl 143.ch 147.ch 1522.eu 1712.be 1717.is 1737.org.nz 1800respect.org.au 1in6.org 3018.fr
  3114.fr 988.ca aa-nederland.nl aasra.info adultchildren.org afsp.org al-anon.org alcoholicos-anonimos.org
  alcoholics-anonymous.org.uk alcool-info-service.fr alcoolicosanonimos.org.br alcooliques-anonymes.fr
  allo119.gouv.fr anar.org anonyme-alkoholiker.de anonyme-sexsuechtige.de apav.pt arretonslesviolences.gouv.fr
  asistenciaalsuicida.org.ar awel.be azzurro.it befrienders.org befrienders.org.my beyondblue.org.au blueknot.org.au
  bornetelefonen.dk bris.se ca.org caritas.de/onlineberatung ccar.us celebraterecovery.com centrumwsparcia.pl
  check-dein-spiel.de childhelp.org childline.or.jp childlineindia.org childlinesa.org.za citizensadvice.org.uk
  coda.org crystalmeth.org cvv.org.br debtorsanonymous.org deluisterlijn.nl dinutvei.no drogues-info-service.fr
  drugs.ie endcan.org eran.org.il fejar.org filsantejeunes.com fortifyprogram.org frauen-gegen-gewalt.de
  frauenhelpline.at galop.org.uk gam-anon.org gamblersanonymous.org.uk gamblingcare.ie gamblinghelponline.org.au
  gbv.org.za giocatorianonimi.org hamogelo.gr harmreduction.org hilfe-portal-missbrauch.de
  hilfe-telefon-missbrauch.online hilfetelefon.de humantraffickinghotline.org iasp.info icallhelpline.org
  inochinodenwa.org intherooms.com ipcko.sk jogadoresanonimos.com.br joinfortify.com joueurs-info-service.fr
  jourhavande-medmanniska.se kein-taeter-werden.de kek-vonal.hu kidshelpline.com.au kidshelpphone.ca
  kindertelefoon.nl kirkens-sos.no klimaka.org.gr krisenchat.de kvinnofridslinjen.se la-strada.org.ua levudenvold.dk
  lifeline.org.au lifeline.org.nz lifelinesa.co.za lifelineukraine.com lifering.org linkabezpeci.cz livslinien.dk
  lucyfaithfull.org.uk malesurvivor.org mankind.org.uk marijuana-anonymous.org mensadviceline.org.uk mensline.org.au
  mentalhelse.no mieli.fi mind.org.uk mind.se mindkorrelatie.nl nami.org nar-anon.org narcotics-anonymous.de
  nasiliu.net natal.org.il nationaldahelpline.org.uk nationaldebtline.org nationaleatingdisorders.org
  nationalsafeplace.org ncmec.org ncmh.gov.ph niebieskalinia.pl nollalinja.fi nspcc.org.uk nummergegenkummer.de
  oa.org opencounseling.com opferhilfe-schweiz.ch pandys.org peluuri.fi pgf.nz pieta.ie polarisproject.org
  pornaddictsanonymous.org qlife.org.au rapecrisis.org.uk rapecrisishelp.ie rataufdraht.at recoveryanswers.org
  recoverydharma.org refuge.org.uk release.org.uk respectphoneline.org.uk rethink.org ruthstraussfoundation.com
  s-anon.org sadag.org samaritans.org.hk samaritansthai.com sane.org.uk saptel.org.mx shelter.org.uk sheltersafe.ca
  slachtofferhulp.nl solidaritefemmes.org sos-amitie.com sos.org.sg sossilenceofsuicide.org sosvozamiga.org
  stepchange.org stodlinjen.se stopblues.fr strongheartshelpline.org suicidecallbackservice.org.au
  suicidepreventionlifeline.org sumithrayo.org switchboard.lgbt talksuicide.ca tele-onthaal.be telefon-doveria.ru
  telefonoamico.it telefonodelaesperanza.org telefonseelsorge.at telefonseelsorge.de telefonulcopilului.ro
  thecalmzone.net themix.org.uk thetrevorproject.mx translifeline.org troubled-desire.com turn2us.org.uk
  u25-deutschland.de vandrevalafoundation.com veiligthuis.nl violenciagenero.igualdad.gob.es wearewithyou.org.uk
  weisser-ring.de womenforsobriety.org womensaid.ie womensaid.org.uk womenslaw.org womensrefuge.org.nz ya-roditel.ru
  yorisoi-chat.jp youthline.co.nz zelfmoord1813.be
`,
};
